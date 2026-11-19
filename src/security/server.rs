//! RADIUS server presented to the WTPs (UDP, 1812 by default).
//!
//! Copyright (c) 2026  Wang Jian
//!
//! Every WTP is configured with the AC as its `auth_server_addr`. An
//! Access-Request therefore arrives here carrying the station's EAP-Response.
//! The SSID (from Called-Station-ID, RFC 3580 §3.20) selects the provider: the
//! built-in authenticators or a proxy to an upstream RADIUS server. Replies
//! carry the next EAP-Request, or an Accept/Reject plus the MS-MPPE keys for
//! the WTP's 4-way handshake (RFC 3579 §4, RFC 2548 §2.4).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rand::Rng;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::security::certs::CertStore;
use crate::security::creds::{Dot1xStore, Provider};
use crate::security::eap::{self, Step};
use crate::security::proxy::{NasInfo, ProxySession};
use crate::security::radius::{self, attr, Packet};
use crate::security::tls::EapTls;
use crate::security::EapPkt;

/// Inactive conversations are dropped after this long. WTPs retransmit while a
/// station retries, so a short grace period is enough.
const SESSION_TTL: Duration = Duration::from_secs(180);
/// How long a finished conversation is kept so a retransmitted final request
/// still gets its cached reply.
const RETRANSMIT_TTL: Duration = Duration::from_secs(30);
/// Upper bound on cached conversations. Every entry owns a TLS session, so a
/// flood of distinct station keys must not grow the map without limit; the
/// least recently seen entry is dropped when the bound is reached.
const MAX_SESSIONS: usize = 1024;
/// One-shot guard for the Message-Authenticator warning.
static MA_WARNED: AtomicBool = AtomicBool::new(false);

type SessionKey = (IpAddr, String, String);
type Sessions = Arc<Mutex<HashMap<SessionKey, Arc<Mutex<Entry>>>>>;

/// One cached reply, keyed by the exact EAP packet that produced it. RADIUS
/// runs over UDP, so a lost response makes the WTP retransmit the identical
/// request; replaying the cached step keeps those duplicates out of the TLS
/// handshake. Comparing the packet also tells a retransmission apart from a new
/// conversation that happens to reuse the same EAP identifier.
struct LastStep {
    eap_id: u8,
    eap: Vec<u8>,
    step: Step,
}

impl LastStep {
    fn matches(&self, eap_id: u8, eap: &[u8]) -> bool {
        self.eap_id == eap_id && self.eap == eap
    }
}

struct Entry {
    auth: Auth,
    last_seen: Instant,
    /// Opaque State echoed to the WTP and back.
    state: Vec<u8>,
    /// Reply to the most recent request (see [`LastStep`]).
    last: Option<LastStep>,
    /// The conversation reached Accept/Reject: only its retransmission may be
    /// served, any other request starts a new session.
    finished: bool,
}

enum Auth {
    Builtin(eap::Session),
    Proxy(ProxySession),
}

/// Serve RADIUS until the task is cancelled. The listener follows the persisted
/// configuration, so enabling 802.1X or changing the port from the web UI takes
/// effect without restarting the AC.
pub async fn serve(store: Arc<Dot1xStore>, certs: Arc<CertStore>) -> Result<()> {
    let sessions: Sessions = Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 4096];
    let mut listener: Option<(SocketAddr, Arc<UdpSocket>, Arc<EapTls>)> = None;
    loop {
        let cfg = store.config()?;
        if !cfg.enabled {
            if listener.take().is_some() {
                info!("[*] 802.1X/RADIUS disabled");
                logx_radius("802.1X RADIUS stopped");
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        if listener.as_ref().map(|(addr, _, _)| *addr) != Some(cfg.listen_addr()) {
            let listen = cfg.listen_addr();
            let sock = match UdpSocket::bind(listen).await {
                Ok(sock) => Arc::new(sock),
                Err(e) => {
                    warn!("[!] cannot bind RADIUS on {listen}: {e}");
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    continue;
                }
            };
            // The TLS profiles rebuild themselves when the identity files
            // change, so a newly issued certificate needs no rebind.
            let tls = Arc::new(EapTls::load_or_create(&crate::security::tls::default_dir())?);
            info!(
                "[*] 802.1X RADIUS server on {listen} (default provider {}, method {})",
                cfg.provider.as_str(),
                cfg.method.as_str()
            );
            logx_radius(&format!(
                "802.1X RADIUS listening on {listen} ({}/{})",
                cfg.provider.as_str(),
                cfg.method.as_str()
            ));
            listener = Some((listen, sock, tls));
        }
        let sock = listener.as_ref().map(|(_, sock, _)| sock.clone()).unwrap();
        let tls = listener.as_ref().map(|(_, _, tls)| tls.clone()).unwrap();
        // A timeout lets the loop pick up configuration changes while idle.
        let received = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await;
        let (n, peer) = match received {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                warn!("[!] RADIUS receive error: {e}");
                continue;
            }
            Err(_) => continue,
        };
        let packet = buf[..n].to_vec();
        let store = store.clone();
        let certs = certs.clone();
        let sessions = sessions.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(&sock, &store, &certs, &tls, &sessions, &packet, peer).await {
                debug!("RADIUS request from {peer} rejected: {e}");
            }
        });
    }
}

async fn handle(
    sock: &UdpSocket,
    store: &Arc<Dot1xStore>,
    certs: &Arc<CertStore>,
    tls: &Arc<EapTls>,
    sessions: &Sessions,
    buf: &[u8],
    peer: SocketAddr,
) -> Result<()> {
    let req = Packet::decode(buf).context("decode RADIUS")?;
    if req.code != radius::ACCESS_REQUEST {
        return Ok(());
    }
    let cfg = store.config()?;
    if !cfg.enabled {
        return Ok(());
    }
    if cfg.shared_secret.is_empty() {
        warn!("[!] 802.1X: shared secret is empty; RADIUS request from {peer} ignored");
        return Ok(());
    }
    let secret = cfg.shared_secret.as_bytes().to_vec();
    match req.get(attr::MESSAGE_AUTHENTICATOR) {
        Some(_) if !req.verify_message_authenticator(&secret) => {
            warn!("[!] RADIUS Message-Authenticator mismatch from {peer}");
            return Ok(());
        }
        // RFC 3579 requires Message-Authenticator on EAP requests; a request
        // without it is dropped.
        None => {
            if !MA_WARNED.swap(true, Ordering::Relaxed) {
                warn!(
                    "[!] RADIUS request from {peer} has no Message-Authenticator; \
                     rejecting it (enable it on the AP for RFC 3579 compliance)"
                );
            } else {
                debug!("RADIUS request from {peer} without Message-Authenticator");
            }
            return Ok(());
        }
        Some(_) => {}
    }
    let Some(eap_bytes) = req.eap_message() else {
        return Ok(());
    };
    let eap = EapPkt::decode(&eap_bytes).context("decode EAP")?;

    let called = req.get_str(attr::CALLED_STATION_ID).unwrap_or_default();
    let ssid = radius::called_station_ssid(&called)
        .unwrap_or("")
        .to_string();
    let calling = req.get_str(attr::CALLING_STATION_ID).unwrap_or_default();
    let override_row = store.ssid_override(&ssid)?;
    let policy = cfg.policy_for(override_row.as_ref());

    let key: SessionKey = (peer.ip(), calling.clone(), ssid);
    let entry = match get_or_create(sessions, key, &policy, certs, tls, store).await {
        Ok(entry) => entry,
        Err(e) => {
            warn!("[!] cannot start 802.1X session: {e}");
            send_reject(sock, &req, &secret, eap.id, peer).await?;
            return Ok(());
        }
    };
    let mut entry = entry.lock().await;
    entry.last_seen = Instant::now();
    // A finished conversation may only serve the retransmission of its last
    // step; anything else starts a fresh authentication in the same entry.
    if entry.finished && !entry.last.as_ref().is_some_and(|l| l.matches(eap.id, &eap_bytes)) {
        let auth = match build_auth(&policy, certs, tls, store) {
            Ok(auth) => auth,
            Err(e) => {
                warn!("[!] cannot start 802.1X session: {e}");
                send_reject(sock, &req, &secret, eap.id, peer).await?;
                return Ok(());
            }
        };
        *entry = fresh_entry(auth);
    }
    if let Some(last) = &entry.last {
        if last.matches(eap.id, &eap_bytes) {
            let reply = response(&req, last.step.clone(), &entry.state, &secret);
            sock.send_to(&reply, peer)
                .await
                .context("send RADIUS retransmission reply")?;
            return Ok(());
        }
    }

    let nas = NasInfo {
        nas_ip: Some(peer.ip()),
        nas_identifier: req.get_str(attr::NAS_IDENTIFIER).unwrap_or_default(),
        calling_station: calling,
        called_station: called,
        user_name: req.get_str(attr::USER_NAME).unwrap_or_default(),
    };

    let step = match &mut entry.auth {
        Auth::Builtin(s) => s.step(&eap),
        Auth::Proxy(p) => p.step(&nas, &eap_bytes).await,
    };
    let step = match step {
        Ok(step) => step,
        Err(e) => {
            debug!("802.1X session error from {peer}: {e}");
            Step::Reject {
                eap: EapPkt::failure(eap.id).encode(),
            }
        }
    };

    let reply = response(&req, step.clone(), &entry.state, &secret);
    entry.finished = matches!(step, Step::Accept { .. } | Step::Reject { .. });
    entry.last = Some(LastStep {
        eap_id: eap.id,
        eap: eap_bytes,
        step,
    });
    sock.send_to(&reply, peer)
        .await
        .context("send RADIUS reply")?;
    Ok(())
}

async fn get_or_create(
    sessions: &Sessions,
    key: SessionKey,
    policy: &crate::security::creds::SsidPolicy,
    certs: &Arc<CertStore>,
    tls: &Arc<EapTls>,
    store: &Arc<Dot1xStore>,
) -> Result<Arc<Mutex<Entry>>> {
    let mut map = sessions.lock().await;
    map.retain(|_, e| {
        e.try_lock()
            .map(|entry| {
                let ttl = if entry.finished {
                    RETRANSMIT_TTL
                } else {
                    SESSION_TTL
                };
                entry.last_seen.elapsed() < ttl
            })
            .unwrap_or(true)
    });
    if let Some(entry) = map.get(&key).cloned() {
        // The caller re-checks `finished` under the entry lock, so an in-flight
        // or finished entry can be returned here without racing.
        return Ok(entry);
    }
    // Bound the cache before inserting: each entry owns a TLS session, so a
    // flood of distinct station keys must not grow the map without limit. The
    // entry for this key is never evicted.
    while map.len() >= MAX_SESSIONS {
        let mut victim: Option<(Instant, SessionKey)> = None;
        for (k, entry) in map.iter() {
            if k == &key {
                continue;
            }
            let Ok(e) = entry.try_lock() else { continue };
            let older = match &victim {
                Some((seen, _)) => e.last_seen < *seen,
                None => true,
            };
            if older {
                victim = Some((e.last_seen, k.clone()));
            }
        }
        // If every candidate is currently locked, evict any other entry so the
        // bound still holds.
        let victim_key = victim
            .map(|(_, k)| k)
            .or_else(|| map.keys().find(|k| *k != &key).cloned());
        match victim_key {
            Some(k) => {
                map.remove(&k);
            }
            None => break,
        }
    }
    let auth = build_auth(policy, certs, tls, store)?;
    let entry = Arc::new(Mutex::new(fresh_entry(auth)));
    map.insert(key, entry.clone());
    Ok(entry)
}

fn build_auth(
    policy: &crate::security::creds::SsidPolicy,
    certs: &Arc<CertStore>,
    tls: &Arc<EapTls>,
    store: &Arc<Dot1xStore>,
) -> Result<Auth> {
    Ok(match policy.provider {
        Provider::Builtin => Auth::Builtin(eap::Session::new(
            policy.method,
            tls.clone(),
            store.clone(),
            certs.clone(),
        )?),
        Provider::External => Auth::Proxy(ProxySession::new(
            &policy.upstream_addr,
            &policy.upstream_secret,
        )?),
    })
}

fn fresh_entry(auth: Auth) -> Entry {
    let mut state = vec![0u8; 16];
    rand::rng().fill_bytes(&mut state);
    Entry {
        auth,
        last_seen: Instant::now(),
        state,
        last: None,
        finished: false,
    }
}

async fn send_reject(
    sock: &UdpSocket,
    req: &Packet,
    secret: &[u8],
    eap_id: u8,
    peer: SocketAddr,
) -> Result<()> {
    let step = Step::Reject {
        eap: EapPkt::failure(eap_id).encode(),
    };
    let reply = response(req, step, &[], secret);
    sock.send_to(&reply, peer)
        .await
        .context("send RADIUS reject")?;
    Ok(())
}

fn response(req: &Packet, step: Step, state: &[u8], secret: &[u8]) -> Vec<u8> {
    let (code, eap, msk) = match step {
        Step::Challenge(eap) => (radius::ACCESS_CHALLENGE, Some(eap), None),
        Step::Accept { eap, msk } => (radius::ACCESS_ACCEPT, Some(eap), msk),
        Step::Reject { eap } => (radius::ACCESS_REJECT, Some(eap), None),
    };
    let mut resp = Packet {
        code,
        id: req.id,
        authenticator: [0u8; 16],
        attrs: Vec::new(),
    };
    if let Some(eap) = &eap {
        resp.add_eap_message(eap);
    }
    if code == radius::ACCESS_CHALLENGE {
        resp.add(attr::STATE, state.to_vec());
    }
    if let Some(msk) = msk {
        if msk.len() >= 64 {
            // MS-MPPE-Recv-Key carries the first 32 MSK octets, Send-Key the
            // second 32 (RFC 2548 §2.4, RFC 3580).
            resp.attrs.push(radius::ms_mppe_attribute(
                radius::MS_MPPE_RECV_KEY,
                &msk[..32],
                &req.authenticator,
                secret,
            ));
            resp.attrs.push(radius::ms_mppe_attribute(
                radius::MS_MPPE_SEND_KEY,
                &msk[32..64],
                &req.authenticator,
                secret,
            ));
        }
    }
    resp.add(attr::MESSAGE_AUTHENTICATOR, vec![0u8; 16]);
    resp.sign_response(&req.authenticator, secret);
    resp.encode()
}

fn logx_radius(msg: &str) {
    crate::logx::system(msg.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retransmission_needs_the_same_packet() {
        let last = LastStep {
            eap_id: 7,
            eap: vec![2, 7, 0, 5, 1],
            step: Step::Challenge(Vec::new()),
        };
        assert!(last.matches(7, &[2, 7, 0, 5, 1]));
        // Same identifier, different body: a new conversation, not a retransmit.
        assert!(!last.matches(7, &[2, 7, 0, 5, 2]));
        assert!(!last.matches(8, &[2, 7, 0, 5, 1]));
    }
}
