//! RADIUS proxy used when an SSID selects `provider = external`.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! The AC is the WTP's RADIUS server, so upstream replies (including the
//! MS-MPPE keys) are re-encoded for the WTP by `server.rs`. This module only
//! speaks the client side (RFC 2865 §3, RFC 3579 §3): forward the EAP-Message
//! and State, verify the response, and lift the keying material out of the
//! MS-MPPE attributes (RFC 2548 §2.4).

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rand::RngExt;
use tokio::net::UdpSocket;

use crate::security::eap::Step;
use crate::security::radius::{self, attr, Packet};
use crate::security::EapPkt;

/// Per-request NAS information forwarded to the upstream server unchanged.
#[derive(Debug, Clone)]
pub struct NasInfo {
    pub nas_ip: Option<IpAddr>,
    pub nas_identifier: String,
    pub calling_station: String,
    pub called_station: String,
    pub user_name: String,
}

/// One proxied conversation with an upstream RADIUS server.
pub struct ProxySession {
    upstream: SocketAddr,
    secret: Vec<u8>,
    upstream_state: Option<Vec<u8>>,
}

impl ProxySession {
    pub fn new(upstream_addr: &str, secret: &str) -> Result<Self> {
        let upstream: SocketAddr = upstream_addr
            .parse()
            .with_context(|| format!("invalid upstream RADIUS address {upstream_addr:?}"))?;
        if secret.is_empty() {
            bail!("upstream RADIUS shared secret is empty");
        }
        Ok(ProxySession {
            upstream,
            secret: secret.as_bytes().to_vec(),
            upstream_state: None,
        })
    }

    /// Forward one EAP-Response upstream and translate the reply.
    pub async fn step(&mut self, nas: &NasInfo, eap: &[u8]) -> Result<Step> {
        let mut req = Packet {
            code: radius::ACCESS_REQUEST,
            id: rand::rng().random::<u8>(),
            authenticator: rand::rng().random::<[u8; 16]>(),
            attrs: Vec::new(),
        };
        let user = if nas.user_name.is_empty() {
            "anonymous"
        } else {
            nas.user_name.as_str()
        };
        req.add(attr::USER_NAME, user.as_bytes().to_vec());
        if let Some(ip) = nas.nas_ip {
            if let IpAddr::V4(v4) = ip {
                req.add(attr::NAS_IP_ADDRESS, v4.octets().to_vec());
            }
        }
        // NAS-Port-Type 19 = Wireless - IEEE 802.11 (IANA RADIUS types).
        req.add(attr::NAS_PORT_TYPE, vec![19]);
        if !nas.calling_station.is_empty() {
            req.add(
                attr::CALLING_STATION_ID,
                nas.calling_station.as_bytes().to_vec(),
            );
        }
        if !nas.called_station.is_empty() {
            req.add(
                attr::CALLED_STATION_ID,
                nas.called_station.as_bytes().to_vec(),
            );
        }
        if !nas.nas_identifier.is_empty() {
            req.add(attr::NAS_IDENTIFIER, nas.nas_identifier.as_bytes().to_vec());
        }
        if let Some(state) = &self.upstream_state {
            req.add(attr::STATE, state.clone());
        }
        req.add_eap_message(eap);
        req.add(attr::MESSAGE_AUTHENTICATOR, vec![0u8; 16]);
        req.sign_request(&self.secret);

        let reply = exchange(self.upstream, &req).await?;
        if !reply.verify_response(&req.authenticator, &self.secret) {
            bail!("upstream RADIUS response authenticator mismatch");
        }
        if reply.get(attr::MESSAGE_AUTHENTICATOR).is_some()
            && !reply.verify_response_message_authenticator(&req.authenticator, &self.secret)
        {
            bail!("upstream RADIUS Message-Authenticator mismatch");
        }

        match reply.code {
            radius::ACCESS_CHALLENGE => {
                self.upstream_state = reply.get(attr::STATE).map(|s| s.to_vec());
                let eap = reply
                    .eap_message()
                    .ok_or_else(|| anyhow::anyhow!("upstream Challenge carries no EAP-Message"))?;
                Ok(Step::Challenge(eap))
            }
            radius::ACCESS_ACCEPT => {
                let recv =
                    reply.ms_mppe_key(radius::MS_MPPE_RECV_KEY, &req.authenticator, &self.secret);
                let send =
                    reply.ms_mppe_key(radius::MS_MPPE_SEND_KEY, &req.authenticator, &self.secret);
                let msk = match (recv, send) {
                    (Some(r), Some(s)) => Some([r, s].concat()),
                    _ => None,
                };
                let eap = reply
                    .eap_message()
                    .unwrap_or_else(|| EapPkt::success(eap_id(eap)).encode());
                Ok(Step::Accept { eap, msk })
            }
            radius::ACCESS_REJECT => {
                let eap = reply
                    .eap_message()
                    .unwrap_or_else(|| EapPkt::failure(eap_id(eap)).encode());
                Ok(Step::Reject { eap })
            }
            other => bail!("unexpected upstream RADIUS code {other}"),
        }
    }
}

fn eap_id(eap: &[u8]) -> u8 {
    eap.get(1).copied().unwrap_or(0)
}

/// Send a request and wait for the matching reply, retrying twice.
async fn exchange(upstream: SocketAddr, req: &Packet) -> Result<Packet> {
    // Match the socket family to the upstream address so IPv6 servers work.
    let bind = match upstream {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::from([0u8; 4]), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::from([0u8; 16]), 0),
    };
    let sock = UdpSocket::bind(bind)
        .await
        .context("bind RADIUS proxy socket")?;
    let wire = req.encode();
    for _ in 0..3 {
        sock.send_to(&wire, upstream)
            .await
            .context("send upstream RADIUS request")?;
        let mut buf = [0u8; 4096];
        match tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if from.ip() != upstream.ip() {
                    continue;
                }
                if let Ok(p) = Packet::decode(&buf[..n]) {
                    if p.id == req.id {
                        return Ok(p);
                    }
                }
            }
            Ok(Err(e)) => return Err(e).context("receive upstream RADIUS response"),
            Err(_) => continue,
        }
    }
    bail!("upstream RADIUS server {upstream} timed out")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_upstream_configuration() {
        assert!(ProxySession::new("not-an-address", "secret").is_err());
        assert!(ProxySession::new("10.0.0.1:1812", "").is_err());
        assert!(ProxySession::new("10.0.0.1:1812", "secret").is_ok());
    }
}
