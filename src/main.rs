//! CAPWAP Access Controller entrypoint: UDP/DTLS session dispatch and device orchestration.
//!
//! Copyright (c) 2026  Wang Jian

mod bootstrap;
mod capability;
mod capwap;
mod config;
mod connection;
mod db;
mod device;
mod dtls_local;
mod dump;
mod elements;
mod firmware;
mod fleet;
mod logx;
mod net;
mod radio;
mod roaming;
mod security;
mod settings;
mod stage1;
mod station;
mod vendor;
mod wcfg;
mod web;
mod wtpcmd;

use anyhow::{anyhow, Result};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, Mutex},
};
use tracing::{debug, error, info, warn};

use capwap::{CtrlMsg, CwElem, MsgElemType, MsgType, WtpContext, WtpState};
use elements::BaseElem;
use vendor::profile::VendorProfile;

/// Image name carried by a Reset Request's Image Identifier on the RFC and
/// TP-Link paths (AC100 names its own software version there). H3C ignores it:
/// its reset requests carry the fixed `all_version` image identifier.
const RESET_IMAGE_NAME: &[u8] = b"all_version";

/// Image Data block size used for firmware downloads. 512 bytes stays well
/// below the smallest MTU of the control path and matches the historical
/// transfer shape of the supported WTPs.
const IMAGE_BLOCK_SIZE: usize = 512;
/// Huawei image pieces carry an 8-byte header and the AP caps payload at 1020.
const HUAWEI_IMAGE_BLOCK_SIZE: usize = vendor::huawei::IMAGE_BLOCK_SIZE;

/// Active Huawei image metadata needed by the CAPWAP update protocol.
#[derive(Debug, Clone)]
struct HuaweiFwInfo {
    kind: firmware::FirmwareKind,
    file_name: String,
    version: String,
    base_version: String,
}

/// Gap between the Image Data Response and the first block on the H3C path. The
/// AX60 reads datagrams while it waits for the answer to its Image Data Request
/// (WTP.dis `sub_15CB0`), so a block sent in the same burst never reaches its
/// Image Data state.
const FIRST_BLOCK_DELAY_MS: u64 = 500;

/// Delay before the H3C Run-state Reset Request. The AX60 answers a Reset
/// Request in the same burst as the last Image Data Response immediately
/// (result 0) but then does not flash or reboot (`CWWTPManageGenericRunMessage`
/// still holds the download state); sending the reset a moment later lets the
/// WTP settle and actually run `MW_UpdateApp`.
const RESET_DELAY: Duration = Duration::from_secs(3);

/// Gap between Reset Request retries while the WTP keeps its session. A reset
/// that takes effect reboots the WTP (the session dies), so retries only fire
/// when the previous reset did not stick.
const RESET_RETRY: Duration = Duration::from_secs(10);

/// Reset Requests sent before giving up on one transfer.
const RESET_ATTEMPTS: u32 = 3;

/// How long to wait for the WTP's reply to a serialized vendor push frame
/// before releasing the next one (`WtpContext::push_queue`). AC100's own pacing
/// is ~2.3s; this leaves margin for a slower WTP without stalling the push.
const PUSH_REPLY_TIMEOUT: Duration = Duration::from_secs(12);

/// How long a peer that was steered into plaintext bootstrap may start its
/// plaintext Join/Configure session. Long enough to cover the WTP's retry after
/// a pending-approval refusal, short enough that a stale entry expires.
const BOOTSTRAP_PEER_TTL: Duration = Duration::from_secs(300);

/// Cached per-peer entries expire this long after their last refresh.
const PEER_CACHE_TTL: Duration = Duration::from_secs(3600);
/// How often the control loop evicts stale peer-cache and bootstrap entries.
const PEER_CACHE_SWEEP: Duration = Duration::from_secs(60);

/// Per-peer cache value with a last-seen timestamp. Discovery is answered on
/// the unauthenticated plaintext path, so the peer maps must be bounded: a
/// scanner spraying spoofed source IPs must not grow them without limit.
struct PeerCacheEntry<T> {
    value: T,
    seen: Instant,
}

/// Delay after the Change State Event Response carrying the PSK before the
/// Reset Request that makes the WTP reconnect with PSK DTLS. Gives the WTP
/// time to persist the PSK and finish the first Run-entry configuration.
const PSK_RESET_DELAY: Duration = Duration::from_secs(5);

/// Route entry for one live CAPWAP session.
#[derive(Clone)]
struct SessionRoute {
    tx: mpsc::Sender<Vec<u8>>,
    plaintext: bool,
}

/// Framing used for a session's control messages. It is the detected profile of
/// the peer's device, so several vendors' WTPs can share one miniac.
fn frame(profile: vendor::profile::VendorProfile) -> vendor::framing::CtrlFrame {
    profile.frame()
}

/// Base MAC from a Discovery Request's WTP Board Data element (38).
fn mac_from_discovery_packet(pkt: &[u8]) -> Option<device::Mac> {
    if pkt.len() < 16 {
        return None;
    }
    let mut off = 16;
    while off + 4 <= pkt.len() {
        let tag = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let len = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) as usize;
        let value = pkt.get(off + 4..off + 4 + len)?;
        if tag == MsgElemType::WTP_BOARD_DATA {
            if let Some(board) = elements::WtpBoardData::decode(value) {
                if let Some(mac) = board.base_mac() {
                    return Some(mac);
                }
            }
        }
        off += 4 + len;
    }
    None
}

/// Whether an inbound datagram is a DTLS record for a session on the control
/// port. RFC 5415 §4.1/§4.2 prefix every DTLS-carried CAPWAP datagram with the
/// 4-byte CAPWAP DTLS Header, whose first byte is 1 (Preamble Version 0, Type 1
/// = DTLS). Clear-text CAPWAP uses Preamble Type 0, i.e. a first byte of 0.
fn is_dtls_frame(pkt: &[u8]) -> bool {
    pkt.first() == Some(&1)
}

/// Whether a datagram opens a new DTLS handshake: after the 4-byte CAPWAP DTLS
/// header, a handshake record (content type 22) whose first message is a
/// ClientHello (type 1).
fn is_dtls_client_hello(pkt: &[u8]) -> bool {
    is_dtls_frame(pkt) && pkt.get(4) == Some(&22) && pkt.get(17) == Some(&1)
}

#[tokio::main]
async fn main() -> Result<()> {
    // Honor RUST_LOG (e.g. RUST_LOG=debug) for runtime message-level tracing.
    // Stamp events in the host's local time (with its UTC offset) so log files
    // line up with the host clock instead of UTC.
    tracing_subscriber::fmt()
        .with_target(true)
        .with_timer(logx::LocalTimer)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let settings = settings::load()?;

    if let Some(dump_path) = &settings.dump_file {
        let path = dump_path
            .to_str()
            .ok_or_else(|| anyhow!("dump path {} is not UTF-8", dump_path.display()))?;
        dump::open(path)?;
        info!("[*] plaintext control dump -> {}", dump_path.display());
    }
    info!(
        "[*] CAPWAP peer allow list: {:?}; binds {:?}{}",
        settings.source.allow,
        settings.capwap.binds,
        settings
            .capwap
            .iface
            .as_ref()
            .map(|i| format!(" on {i}"))
            .unwrap_or_default()
    );

    // One DTLS identity per vendor profile: the detected device profile picks
    // the certificate directory (vendor override or the default identity set).
    let dtls_configs: Arc<
        HashMap<vendor::profile::VendorProfile, Arc<rtc_dtls::config::HandshakeConfig>>,
    > = {
        use vendor::profile::VendorProfile;
        let mut m = HashMap::new();
        // RG-AP1920 (RGOS 11.9) is built with CONFIG_CAPWAP_HAVE_DTLS and starts
        // a DTLS handshake by default, unlike the RG-AP120-A, so the Ruijie
        // profile needs an identity entry of its own.
        for p in [
            VendorProfile::H3c,
            VendorProfile::Huawei,
            VendorProfile::TpLink,
            VendorProfile::Ruijie,
            VendorProfile::Rfc,
        ] {
            m.insert(p, generate_dtls_config(p, None)?);
        }
        Arc::new(m)
    };

    // Peer IP -> profile detected from the device's Discovery/Join Request. Keyed
    // by IP, not the full socket address: some WTPs (TP-Link TL-AP1300GI, H3C
    // AX60) start DTLS from a different source port than their Discovery, so a
    // port-keyed map would miss and misdetect the profile at DTLS time.
    let peer_profiles: Arc<Mutex<HashMap<IpAddr, PeerCacheEntry<VendorProfile>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Peer IP -> WTP MAC learned from Discovery/Join, used to pick the
    // per-device bootstrap PSK when the DTLS ClientHello arrives.
    let peer_macs: Arc<Mutex<HashMap<IpAddr, PeerCacheEntry<device::Mac>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    // Peer IP -> time it was steered into plaintext bootstrap. Only peers in
    // this set may open a plaintext CAPWAP session.
    let bootstrap_peers: Arc<Mutex<HashMap<IpAddr, Instant>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let dispatcher_map: Arc<Mutex<HashMap<SocketAddr, SessionRoute>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let db = Arc::new(db::Db::open("miniac.db")?);
    let devices = Arc::new(device::DeviceStore::new(db.clone()));
    // Liveness is runtime state: it stays in memory while the AC runs and is
    // written once on an orderly exit, so a WTP reporting every ~20 s costs no
    // disk write.
    {
        let devices = devices.clone();
        tokio::spawn(async move {
            let mut term =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(sig) => sig,
                    Err(e) => {
                        warn!("[!] SIGTERM handler unavailable: {e}");
                        return;
                    }
                };
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = term.recv() => {},
            }
            info!("[*] exit: flushing runtime state");
            if let Err(e) = devices.flush_last_seen() {
                warn!("[!] last_seen flush failed: {e}");
            }
            logx::system("runtime state flushed".to_string());
            std::process::exit(0);
        });
    }
    let radios = Arc::new(radio::RadioStore::new(db.clone()));
    let stations = Arc::new(station::StationStore::new(db.clone()));
    let profiles = Arc::new(security::ProfileStore::new(db.clone())); // 802.1X / RSN policy store
    let dot1x = Arc::new(security::creds::Dot1xStore::new(db.clone())); // 802.1X RADIUS config + EAP users
    let certs = Arc::new(security::certs::CertStore::new(
        db.clone(),
        security::certs::CertStore::default_dir(),
    )); // 802.1X CA and issued certificates
    let shares = Arc::new(security::shares::ShareStore::new(db.clone())); // certificate share links
    let fw = Arc::new(firmware::FirmwareStore::with_root(db.clone(), "firmware")); // image catalog + upgrade audit
    std::fs::create_dir_all("firmware")?;
    let fw_policy = Arc::new(firmware::FirmwarePolicy::new(db.clone())?); // join-time upgrade switch (default off)
    let upgrade_reg = Arc::new(firmware::UpgradeRegistry::new()); // web -> live-session firmware trigger
    let cfg_update_reg = Arc::new(config::ConfigUpdateRegistry::new()); // web -> live-session config-update trigger
    let wtp_cmd_reg = Arc::new(wtpcmd::WtpCmdRegistry::new()); // web -> live-session reset/disable/release-client trigger
    let wcfg = Arc::new(wcfg::WirelessConfigStore::new(db.clone())); // global wireless config + overrides + pending set
    let caps = Arc::new(fleet::ProductCapsStore::new(db.clone())); // product capability registry for the security recommender
    let features = Arc::new(capability::registry::FeatureRegistry::from_db(&db)?); // AP-side 11k/v/r feature registry
                                                                                   // Global roaming policy: DB-backed once the web plane saves it; the [h3c]
                                                                                   // settings only seed the first run so existing deployments keep their values.
    let roaming_defaults = roaming::RoamingPolicy {
        band_steer: settings.h3c.band_navigation != 0,
        rssi_steer: settings.h3c.roaming != 0,
        rssi: settings.h3c.roaming_rssi,
        kick_rssi: settings.h3c.forbidden_rssi,
        period: settings.h3c.roaming_period,
        dot11r: settings.h3c.dot11r != 0,
        ..roaming::RoamingPolicy::default()
    };
    let roaming_policy = Arc::new(roaming::RoamingPolicyStore::new(
        db.clone(),
        roaming_defaults,
    )?);
    info!("[*] persistence ready (miniac.db)");
    logx::system("persistence initialized (miniac.db)".to_string());

    // M7: web management plane (REST + embedded frontend), shared store handles.
    // Defaults to loopback HTTP; HTTPS starts only when configured and is the
    // only listener allowed beyond loopback (enforced in settings validation).
    let web_state = std::sync::Arc::new(web::AppData::new(
        devices.clone(),
        radios.clone(),
        stations.clone(),
        profiles.clone(),
        dot1x.clone(),
        certs.clone(),
        shares,
        fw.clone(),
        fw_policy.clone(),
        upgrade_reg.clone(),
        cfg_update_reg.clone(),
        wtp_cmd_reg.clone(),
        wcfg.clone(),
        caps.clone(),
        features.clone(),
        roaming_policy.clone(),
    ));
    {
        let web_settings = settings.web.clone();
        tokio::spawn(async move {
            if let Err(e) = web::serve(web_state, web_settings).await {
                error!("web server: {e}");
            }
        });
    }

    // M9: 802.1X authenticator. The AC answers its WTPs' RADIUS requests
    // (built-in PEAP/EAP-TLS or a proxy to an external RADIUS server). The
    // listener only starts when `dot1x_config.enabled` is set.
    {
        let dot1x = dot1x.clone();
        let certs = certs.clone();
        tokio::spawn(async move {
            if let Err(e) = security::server::serve(dot1x, certs).await {
                error!("802.1X RADIUS server: {e}");
            }
        });
    }

    // M8: H3C FIT-AP stage-1 discovery responder. The WTP leases its own IP,
    // gateway and the AC address (DHCP-like) over the private port 10087 before
    // it starts CAPWAP unicast on 5246. The pool defaults to
    // 192.168.5.50..192.168.5.80 (persisted in miniac.db); the AC address is
    // the address the request arrived on, so a multihomed AC needs no override.
    if settings.stage1.enabled {
        let stage_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), stage1::STAGE1_PORT);
        let pool = std::sync::Arc::new(stage1::AcPool::prefill(
            db.clone(),
            settings.stage1.pool_start,
            settings.stage1.pool_end,
            settings.stage1.gateway,
            settings.stage1.netmask(),
        )?);
        info!(
            "[*] stage-1 pool {}-{} (net {}/{}) gw {}",
            settings.stage1.pool_start,
            settings.stage1.pool_end,
            settings.stage1.net.0,
            settings.stage1.net.1,
            settings
                .stage1
                .gateway
                .map(|g| g.to_string())
                .unwrap_or_else(|| "ingress AC".to_string()),
        );
        let source = std::sync::Arc::new(settings.source.clone());
        let iface = settings.capwap.iface.clone();
        let net = settings.stage1.net;
        tokio::spawn(async move {
            if let Err(e) = stage1::serve(stage_bind, pool, source, iface, net).await {
                error!("stage-1 discovery server: {e}");
            }
        });
    } else {
        info!("[*] stage-1 discovery responder disabled");
    }

    // CAPWAP control plane: one UDP socket per configured bind (RFC 5415 control
    // port is fixed at 5246; only the bind address is configurable). With no
    // bind, listen on the IPv4 and IPv6 wildcards to receive broadcast
    // discovery; a specific unicast bind receives no broadcast, so discovery
    // must then be unicast or DTLS to that address.
    let source = std::sync::Arc::new(settings.source.clone());
    let mut control_tasks = Vec::new();
    for bind in &settings.capwap.binds {
        let socket = match net::bind_udp(*bind, settings.capwap.iface.as_deref()) {
            Ok(s) => Arc::new(s),
            Err(e) if bind.ip().is_unspecified() && bind.is_ipv6() => {
                // IPv6 may be disabled on the host; the IPv4 wildcard still
                // serves the APs.
                warn!("[!] CAPWAP bind {bind} unavailable, continuing without IPv6: {e}");
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        info!("[!] miniac control listening on {bind}");
        logx::system(format!("AC control listening on {bind}"));
        control_tasks.push(tokio::spawn(run_control_socket(
            socket,
            dispatcher_map.clone(),
            peer_profiles.clone(),
            peer_macs.clone(),
            bootstrap_peers.clone(),
            dtls_configs.clone(),
            devices.clone(),
            radios.clone(),
            stations.clone(),
            fw.clone(),
            fw_policy.clone(),
            upgrade_reg.clone(),
            cfg_update_reg.clone(),
            wtp_cmd_reg.clone(),
            wcfg.clone(),
            features.clone(),
            roaming_policy.clone(),
            dot1x.clone(),
            source.clone(),
            settings.h3c,
        )));
    }

    for task in control_tasks {
        task.await
            .map_err(|e| anyhow!("control task join: {e}"))??;
    }
    Ok(())
}

/// Per-address CAPWAP control dispatch loop: match in-progress sessions by
/// peer, answer Discovery Request, and hand off new DTLS hellos to a fresh
/// session thread.
async fn run_control_socket(
    socket: Arc<UdpSocket>,
    dispatcher_map: Arc<Mutex<HashMap<SocketAddr, SessionRoute>>>,
    peer_profiles: Arc<Mutex<HashMap<IpAddr, PeerCacheEntry<VendorProfile>>>>,
    peer_macs: Arc<Mutex<HashMap<IpAddr, PeerCacheEntry<device::Mac>>>>,
    bootstrap_peers: Arc<Mutex<HashMap<IpAddr, Instant>>>,
    dtls_configs: Arc<
        HashMap<vendor::profile::VendorProfile, Arc<rtc_dtls::config::HandshakeConfig>>,
    >,
    devices: Arc<device::DeviceStore>,
    radios: Arc<radio::RadioStore>,
    stations: Arc<station::StationStore>,
    fw: Arc<firmware::FirmwareStore>,
    fw_policy: Arc<firmware::FirmwarePolicy>,
    upgrade_reg: Arc<firmware::UpgradeRegistry>,
    cfg_update_reg: Arc<config::ConfigUpdateRegistry>,
    wtp_cmd_reg: Arc<wtpcmd::WtpCmdRegistry>,
    wcfg: Arc<wcfg::WirelessConfigStore>,
    features: Arc<capability::registry::FeatureRegistry>,
    roaming_policy: Arc<roaming::RoamingPolicyStore>,
    dot1x: Arc<security::creds::Dot1xStore>,
    source: Arc<settings::SourceFilter>,
    h3c: settings::H3cSettings,
) -> Result<()> {
    let mut buf = [0u8; 2048];
    // Rate-limited log for dropped peers: an exposed AC must not let a remote
    // scanner turn drops into unbounded log/CPU work.
    let mut last_drop_log = Instant::now() - Duration::from_secs(60);
    let mut dropped = 0u64;
    let mut last_sweep = Instant::now();
    loop {
        let (n, peer, info) = net::recv_from(&socket, &mut buf).await?;
        if !source.permits(peer.ip(), &info) {
            dropped += 1;
            if last_drop_log.elapsed() >= Duration::from_secs(5) {
                warn!(
                    "[?] {} CAPWAP packet(s) from disallowed source(s) dropped (last {})",
                    dropped, peer
                );
                dropped = 0;
                last_drop_log = Instant::now();
            }
            continue;
        }
        // Evict stale peer-cache and bootstrap entries: Discovery is answered
        // before any authentication, so entries are attacker-refillable and
        // must expire instead of growing without bound.
        if last_sweep.elapsed() >= PEER_CACHE_SWEEP {
            let now = Instant::now();
            peer_profiles
                .lock()
                .await
                .retain(|_, e| now.duration_since(e.seen) < PEER_CACHE_TTL);
            peer_macs
                .lock()
                .await
                .retain(|_, e| now.duration_since(e.seen) < PEER_CACHE_TTL);
            bootstrap_peers
                .lock()
                .await
                .retain(|_, t| now.duration_since(*t) < BOOTSTRAP_PEER_TTL);
            last_sweep = now;
        }
        let pkt = buf[..n].to_vec();
        // AC address(es) for this datagram: the destination for unicast, the
        // ingress interface's addresses for broadcast/multicast. This lets a
        // multihomed AC advertise only addresses the WTP can reach.
        let mut ac_ips = net::ac_ipv4_list(&info, socket.local_addr().ok());
        if ac_ips.is_empty() {
            warn!(
                "[!] from {}: no AC address on ifindex {}, falling back to 192.168.0.2",
                peer, info.ifindex
            );
            ac_ips.push(Ipv4Addr::new(192, 168, 0, 2));
        }
        use vendor::profile::VendorProfile;

        // Profile already detected for this peer's device, if any (in-session
        // traffic and DTLS handshakes reuse it, even from a new source port).
        // After an AC restart the cache is empty, so fall back to the vendor
        // recorded for the device's last IP address.
        let known_profile = {
            let map = peer_profiles.lock().await;
            map.get(&peer.ip()).map(|e| e.value)
        }
        .or_else(|| {
            devices
                .by_ip(&peer.ip().to_string())
                .ok()
                .flatten()
                .and_then(|d| d.vendor.as_deref().and_then(VendorProfile::for_vendor_name))
        });

        let route = {
            let map = dispatcher_map.lock().await;
            map.get(&peer).cloned()
        };

        if let Some(route) = route {
            // A restarted peer begins again with a plaintext Discovery Request;
            // from a live address that means its old session is gone, so drop it
            // and answer. Anything else belongs to the live session.
            if pkt.first() == Some(&0) && pkt.get(11) == Some(&1) {
                info!(
                    "[<] from {}: Discovery Request on a live address, replacing session",
                    peer
                );
                dispatcher_map.lock().await.remove(&peer);
                // fall through to answer the Discovery
            } else if route.plaintext && is_dtls_client_hello(&pkt) {
                // The WTP finished PSK provisioning and switched to DTLS on the
                // same address; replace the bootstrap session.
                info!(
                    "[<] from {}: DTLS ClientHello replacing plaintext session",
                    peer
                );
                dispatcher_map.lock().await.remove(&peer);
                // fall through to start the DTLS session
            } else if route.tx.is_closed() {
                // The session ended (e.g. a pending Join was refused); drop the
                // stale route so a retry can start a fresh session.
                dispatcher_map.lock().await.remove(&peer);
                // fall through to handle the packet as a new session
            } else {
                let deliver = if route.plaintext {
                    !is_dtls_frame(&pkt)
                } else {
                    is_dtls_frame(&pkt)
                };
                if deliver {
                    let _ = route.tx.try_send(pkt);
                }
                continue;
            }
        }

        // 3. New Discovery
        if pkt.first() == Some(&0) && pkt.get(11) == Some(&1) {
            // MsgType: 1 (Discovery Request)
            info!("[<] from {}: disc req", peer);

            // The profile is detected from the device's own Discovery
            // Request.
            let prof = VendorProfile::detect(&pkt);
            peer_profiles.lock().await.insert(
                peer.ip(),
                PeerCacheEntry {
                    value: prof,
                    seen: Instant::now(),
                },
            );

            let mac = mac_from_discovery_packet(&pkt);
            if let Some(mac) = mac {
                peer_macs.lock().await.insert(
                    peer.ip(),
                    PeerCacheEntry {
                        value: mac,
                        seen: Instant::now(),
                    },
                );
            }
            let dev = match mac {
                Some(mac) => devices.get(mac).ok().flatten(),
                None => devices.by_ip(&peer.ip().to_string()).ok().flatten(),
            };
            if let (None, Some(d)) = (mac, dev.as_ref()) {
                peer_macs.lock().await.insert(
                    peer.ip(),
                    PeerCacheEntry {
                        value: d.mac,
                        seen: Instant::now(),
                    },
                );
            }
            // A WTP needs plaintext bootstrap until it has been approved and
            // has actually received a PSK. Generating the PSK only when the
            // Change State Event Response is sent keeps an approved-but-never-
            // provisioned AP on the bootstrap path instead of failing PSK DTLS.
            let bootstrap = if prof.supports_psk_bootstrap() {
                let provisioned = match &dev {
                    Some(d) => d.approved && devices.psk(d.mac).ok().flatten().is_some(),
                    None => false,
                };
                !provisioned
            } else {
                false
            };
            if bootstrap {
                bootstrap_peers
                    .lock()
                    .await
                    .insert(peer.ip(), Instant::now());
            } else {
                bootstrap_peers.lock().await.remove(&peer.ip());
            }

            // The AC advertises its own control address (AC IPv4 List) so the
            // WTP knows which destination to start DTLS/Join against.
            match prof.discovery_response_for(&pkt, &ac_ips, b"My AC", bootstrap) {
                Some(resp) => {
                    let mode = if bootstrap { "bootstrap" } else { "secure" };
                    logx::device(format!(
                        "Discovery response to {} ({}B, {})",
                        peer,
                        resp.len(),
                        mode
                    ));
                    socket.send_to(&resp, peer).await?;
                }
                None => warn!("[?] disc req from {} not {:?}-framed, dropped", peer, prof),
            }
        }

        // Plaintext bootstrap Join/Configure traffic: only accepted from peers
        // that were just steered into bootstrap mode, and only for profiles that
        // support the flow.
        if pkt.first() == Some(&0) && pkt.get(11) != Some(&1) && pkt.len() >= 16 {
            let prof = known_profile.unwrap_or_default();
            let bootstrap_ok = prof.supports_psk_bootstrap()
                && bootstrap_peers
                    .lock()
                    .await
                    .get(&peer.ip())
                    .is_some_and(|t| t.elapsed() < BOOTSTRAP_PEER_TTL);
            if bootstrap_ok {
                info!(
                    "[<] from {}: plaintext bootstrap session ({:?})",
                    peer, prof
                );
                let config = dtls_configs
                    .get(&prof)
                    .cloned()
                    .unwrap_or_else(|| dtls_configs[&VendorProfile::Rfc].clone());
                let tx = start_new_session(
                    peer,
                    prof,
                    &dispatcher_map,
                    &socket,
                    &config,
                    true,
                    devices.clone(),
                    radios.clone(),
                    stations.clone(),
                    fw.clone(),
                    fw_policy.clone(),
                    upgrade_reg.clone(),
                    cfg_update_reg.clone(),
                    wtp_cmd_reg.clone(),
                    wcfg.clone(),
                    features.clone(),
                    roaming_policy.clone(),
                    dot1x.clone(),
                    ac_ips[0],
                    h3c,
                    bootstrap_peers.clone(),
                )
                .await;
                let _ = tx.send(pkt).await;
                continue;
            }
        }

        // A fresh DTLS hello: reuse the profile detected at Discovery for this
        // peer's address (WTPs often start DTLS from a new source port). A
        // ClientHello carries no vendor information, so an unknown peer falls
        // back to the vendor-neutral RFC profile until a Discovery refines it.
        let prof = known_profile.unwrap_or_default();
        if is_dtls_frame(&pkt) {
            if !is_dtls_client_hello(&pkt) {
                // Application data for a session we do not have (e.g. after an AC
                // restart). No DTLS state to feed it into, so drop it; the peer
                // re-discovers after its own timeout.
                debug!("[<] from {}: dtls frame for unknown session, dropped", peer);
                continue;
            }
            info!("[<] from {}: direct dtls hello ({:?})", peer, prof);
            peer_profiles.lock().await.insert(
                peer.ip(),
                PeerCacheEntry {
                    value: prof,
                    seen: Instant::now(),
                },
            );
            let psk = if prof.supports_psk_bootstrap() {
                let mac = {
                    let map = peer_macs.lock().await;
                    map.get(&peer.ip()).map(|e| e.value)
                };
                let from_mac = mac.and_then(|mac| match devices.get(mac) {
                    Ok(Some(d)) if d.approved => devices.psk(mac).ok().flatten(),
                    _ => None,
                });
                from_mac.or_else(|| {
                    devices
                        .approved_psk_for_ip(&peer.ip().to_string())
                        .ok()
                        .flatten()
                })
            } else {
                None
            };
            let config = match psk.as_deref() {
                Some(key) => {
                    info!("[<] from {}: dtls hello with PSK ({:?})", peer, prof);
                    generate_dtls_config(prof, Some(key))?
                }
                None => dtls_configs
                    .get(&prof)
                    .cloned()
                    .unwrap_or_else(|| dtls_configs[&VendorProfile::Rfc].clone()),
            };
            let tx = start_new_session(
                peer,
                prof,
                &dispatcher_map,
                &socket,
                &config,
                false,
                devices.clone(),
                radios.clone(),
                stations.clone(),
                fw.clone(),
                fw_policy.clone(),
                upgrade_reg.clone(),
                cfg_update_reg.clone(),
                wtp_cmd_reg.clone(),
                wcfg.clone(),
                features.clone(),
                roaming_policy.clone(),
                dot1x.clone(),
                ac_ips[0],
                h3c,
                bootstrap_peers.clone(),
            )
            .await;
            let _ = tx.send(pkt).await;
            continue;
        }
    }
}

/// Device identifier (board MAC) of a WTP that is joining.
///
/// The RFC path reads the WTP Board Data element (38) as RFC 5415 4.6.40
/// defines it - a vendor identifier followed by board data sub-elements - and
/// takes the Base MAC Address sub-element (type 4). Vendors that do not report
/// the MAC there are consulted first through their own module, so the RFC path
/// stays protocol-conformant.
fn wtp_mac_from_elems(
    elems: &HashMap<u16, Vec<CwElem>>,
    profile: vendor::profile::VendorProfile,
) -> Option<device::Mac> {
    use vendor::profile::VendorProfile;
    if profile == VendorProfile::H3c {
        if let Some(mac) = vendor::h3c::wtp_mac(elems) {
            return Some(mac);
        }
    }
    match elems
        .get(&MsgElemType::WTP_BOARD_DATA)
        .and_then(|v| v.first())
    {
        Some(CwElem::Unknown(_, body)) => elements::WtpBoardData::decode(body)?.base_mac(),
        _ => None,
    }
}

/// WTP model string from the WTP Board Data model number (RFC 5415 §4.6.40
/// sub-element 0). WTPs report it either as a NUL-padded text name (H3C
/// "SWBA1B0") or as a binary model code, which is rendered as hex.
fn wtp_model_from_elems(elems: &HashMap<u16, Vec<CwElem>>) -> Option<String> {
    let Some(CwElem::Unknown(_, body)) = elems
        .get(&MsgElemType::WTP_BOARD_DATA)
        .and_then(|v| v.first())
    else {
        return None;
    };
    let board = elements::WtpBoardData::decode(body)?;
    let value = board
        .sub_elems
        .iter()
        .find(|(t, _)| *t == elements::board_data::MODEL_NUMBER)
        .map(|(_, v)| v.as_slice())?;
    Some(render_model(value))
}

/// Text when the model number is a printable, NUL-terminated string (H3C),
/// else the hexadecimal code the device reported (TP-Link).
fn render_model(value: &[u8]) -> String {
    let text: Vec<u8> = value.iter().copied().take_while(|b| *b != 0).collect();
    if !text.is_empty() && text.iter().all(|b| (0x20..0x7f).contains(b)) {
        String::from_utf8_lossy(&text).into_owned()
    } else {
        value.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Effective AP-side capabilities for one session's WTP, used to apply
/// tier-scoped SSIDs. The stored device row is the single source of truth, so
/// this matches what the web plane materializes from the same row.
fn session_caps(
    features: &capability::registry::FeatureRegistry,
    devices: &device::DeviceStore,
    mac: device::Mac,
) -> capability::DeviceCaps {
    let dev = devices.get(mac).ok().flatten();
    let vendor = dev
        .as_ref()
        .and_then(|d| d.vendor.clone())
        .unwrap_or_default();
    let model = dev
        .as_ref()
        .and_then(|d| d.model.clone())
        .unwrap_or_default();
    let version = dev
        .as_ref()
        .and_then(|d| d.sw_version.clone())
        .unwrap_or_default();
    features.caps_for(&vendor, &model, &version)
}

async fn start_new_session(
    peer: SocketAddr,
    profile: vendor::profile::VendorProfile,
    map: &Arc<Mutex<HashMap<SocketAddr, SessionRoute>>>,
    socket: &Arc<UdpSocket>,
    config: &Arc<rtc_dtls::config::HandshakeConfig>,
    plaintext: bool,
    devices: Arc<device::DeviceStore>,
    radios: Arc<radio::RadioStore>,
    stations: Arc<station::StationStore>,
    fw: Arc<firmware::FirmwareStore>,
    fw_policy: Arc<firmware::FirmwarePolicy>,
    upgrade: Arc<firmware::UpgradeRegistry>,
    cfg_update: Arc<config::ConfigUpdateRegistry>,
    wtp_cmd: Arc<wtpcmd::WtpCmdRegistry>,
    wcfg: Arc<wcfg::WirelessConfigStore>,
    features: Arc<capability::registry::FeatureRegistry>,
    roaming_policy: Arc<roaming::RoamingPolicyStore>,
    dot1x: Arc<security::creds::Dot1xStore>,
    ac_ip: Ipv4Addr,
    h3c: settings::H3cSettings,
    bootstrap_peers: Arc<Mutex<HashMap<IpAddr, Instant>>>,
) -> mpsc::Sender<Vec<u8>> {
    let (tx, rx) = mpsc::channel(100);
    map.lock().await.insert(
        peer,
        SessionRoute {
            tx: tx.clone(),
            plaintext,
        },
    );

    let sock_clone = Arc::clone(socket);
    let conf_clone = Arc::clone(config);

    tokio::spawn(async move {
        info!("[*] with {}: session thread spawned ({:?})", peer, profile);
        if let Err(e) = handle_session(
            peer,
            profile,
            rx,
            sock_clone,
            conf_clone,
            plaintext,
            devices,
            radios,
            stations,
            fw,
            fw_policy,
            upgrade,
            cfg_update,
            wtp_cmd,
            wcfg,
            features,
            roaming_policy,
            dot1x,
            ac_ip,
            h3c,
            bootstrap_peers,
        )
        .await
        {
            warn!("[!] with {}: session end: {}", peer, e);
        }
    });

    tx
}

/// Build the ordered list of WLAN configurations to push to a WTP from its
/// per-radio store entries (`radio_wlans`). Auth type follows the security
/// policy: open networks use the legacy open-authentication byte, anything with
/// a key manager uses RSN.
///
/// Enterprise WLANs are resolved here, not at save time:
/// - a `builtin` RADIUS source becomes this session's AC address, the live
///   `dot1x_config` listen port and its shared secret;
/// - an AP whose effective capability (`product_features` + `AcCap`) cannot
///   express 802.1X is skipped, as is an enterprise WLAN whose endpoint is
///   incomplete. Both are logged without any secret material.
fn configs_from_store(
    radios: &radio::RadioStore,
    mac: device::Mac,
    devices: &device::DeviceStore,
    features: &capability::registry::FeatureRegistry,
    ac_ip: Ipv4Addr,
    dot1x: &security::creds::Dot1xConfig,
) -> Result<Vec<config::WlanConfig>> {
    let caps = session_caps(features, devices, mac);
    let enterprise_ok = caps
        .effective(capability::features::Feature::AkmEap)
        .satisfied();
    let mut out = Vec::new();
    for rw in radios.list_wlans_enabled(mac)? {
        let mut security = rw.security.clone();
        if security.akm.is_enterprise() {
            if !enterprise_ok {
                warn!(
                    "[!] {}: enterprise SSID '{}' skipped (AP cannot express 802.1X)",
                    device::mac_to_str(mac),
                    rw.ssid
                );
                continue;
            }
            let Some(radius) = security.radius.as_mut() else {
                warn!(
                    "[!] {}: enterprise SSID '{}' has no RADIUS policy, skipped",
                    device::mac_to_str(mac),
                    rw.ssid
                );
                continue;
            };
            match radius.source {
                config::RadiusSource::Builtin => {
                    if !dot1x.enabled || dot1x.shared_secret.is_empty() {
                        warn!(
                            "[!] {}: enterprise SSID '{}' skipped (802.1X service disabled or \
                             missing a shared secret)",
                            device::mac_to_str(mac),
                            rw.ssid
                        );
                        continue;
                    }
                    // Advertise the configured RADIUS address when it names a
                    // concrete local interface; otherwise fall back to the AC's
                    // CAPWAP address.
                    radius.auth_server = dot1x
                        .server_ip
                        .trim()
                        .parse::<IpAddr>()
                        .ok()
                        .filter(|ip| !ip.is_unspecified())
                        .map(|ip| ip.to_string())
                        .unwrap_or_else(|| ac_ip.to_string());
                    radius.auth_port = dot1x.listen_port;
                    // The built-in authenticator answers authentication only.
                    radius.acct_server.clear();
                    radius.acct_port = 0;
                    radius.secret = Some(dot1x.shared_secret.clone());
                }
                config::RadiusSource::External => {
                    if radius.auth_server.is_empty()
                        || radius.secret.as_deref().unwrap_or("").is_empty()
                    {
                        warn!(
                            "[!] {}: enterprise SSID '{}' skipped (incomplete external RADIUS \
                             endpoint)",
                            device::mac_to_str(mac),
                            rw.ssid
                        );
                        continue;
                    }
                }
            }
        }
        let auth_type = security.auth_type();
        out.push(config::WlanConfig {
            radio_id: rw.radio_id,
            wlan_id: rw.wlan_id,
            capability: 0x0001, // ESS
            qos: 0,
            auth_type,
            mac_mode: 0,
            tunnel_mode: 0,
            suppress_ssid: !rw.broadcast,
            ssid: rw.ssid.clone().into_bytes(),
            security,
            wlan_enable: rw.wlan_enable,
            isolate: rw.isolate,
            broadcast: rw.broadcast,
            client_count: rw.client_count,
            vlan_id: rw.vlan_id,
            rekey_period: rw.rekey_period,
        });
    }
    Ok(out)
}

/// Read the live 802.1X configuration and build a WTP's push list, so an
/// edited secret or listen port applies to the next push without a restart.
fn configs_for_session(
    radios: &radio::RadioStore,
    mac: device::Mac,
    devices: &device::DeviceStore,
    features: &capability::registry::FeatureRegistry,
    ac_ip: Ipv4Addr,
    dot1x: &security::creds::Dot1xStore,
) -> Result<Vec<config::WlanConfig>> {
    configs_from_store(radios, mac, devices, features, ac_ip, &dot1x.config()?)
}

/// Apply one TP-Link station report: upsert the reported stations and delete the
/// ones the radio no longer reports, since each report is its complete associated
/// set. Returns the change count so only real changes are logged.
fn apply_station_report(
    stations: &station::StationStore,
    wmac: device::Mac,
    rep: &vendor::tplink::StationReport,
) -> Result<usize> {
    let mut changed = 0;
    for st in &rep.stations {
        // The report carries the MAC and RSSI only, so the WLAN id is unknown (0)
        // and the SSID/IP are filled in later from other sources.
        if stations.upsert(
            wmac,
            st.mac,
            rep.radio_id,
            0,
            "associated",
            None,
            None,
            Some(st.rssi),
        )? {
            changed += 1;
        }
    }
    for st in stations.list_by_wtp(wmac)? {
        if st.radio_id == rep.radio_id && !rep.stations.iter().any(|r| r.mac == st.mac) {
            stations.delete(wmac, st.mac)?;
            changed += 1;
        }
    }
    Ok(changed)
}

/// Resolve the image a WTP asked for in the Image Identifier of its Image Data
/// Request: an exact catalogue match wins, otherwise the newest image for the
/// device's vendor / model / hardware version is selected.
fn requested_image(
    fw: &firmware::FirmwareStore,
    devices: &device::DeviceStore,
    mac: Option<device::Mac>,
    elems: &HashMap<u16, Vec<CwElem>>,
    profile: vendor::profile::VendorProfile,
) -> Option<(firmware::FirmwareImage, firmware::ImageIdentifier)> {
    // Image Identifier body: vendor id (u32 BE) followed by the image name.
    let raw = match elems.get(&MsgElemType::IMAGE_ID)?.first()? {
        CwElem::Unknown(_, data) => data,
        _ => return None,
    };
    if raw.len() < 4 {
        return None;
    }
    let vendor_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let id = firmware::ImageIdentifier {
        vendor_id,
        name: raw[4..].to_vec(),
    };
    let dev = mac.and_then(|m| devices.get(m).ok().flatten());
    let vendor = dev
        .as_ref()
        .and_then(|d| d.vendor.clone())
        .unwrap_or_default();
    let model = dev
        .as_ref()
        .and_then(|d| d.model.clone())
        .unwrap_or_default();
    let hw = dev
        .as_ref()
        .and_then(|d| d.hw_version.clone())
        .unwrap_or_default();
    // The identifier payload is a UTF-8 name under RFC or H3C, a binary
    // version under TP-Link, and a vendor id plus sub-TLVs under Ruijie.
    let requested = match profile {
        vendor::profile::VendorProfile::Ruijie => vendor::ruijie::image_identifier_name(&id.name),
        _ => None,
    };
    let requested = requested.unwrap_or_else(|| {
        String::from_utf8_lossy(&id.name)
            .trim_matches('\0')
            .to_string()
    });
    match fw.select_for_wtp(&requested, &vendor, &model, &hw) {
        Ok(Some(img)) => Some((img, id)),
        Ok(None) => None,
        Err(e) => {
            warn!("[!] firmware catalogue lookup failed: {}", e);
            None
        }
    }
}

/// Image Data Response (RFC 5415 9.1.2): Result Code is mandatory, Image
/// Information (size + MD5 of the whole image) is AC-side and optional.
fn image_data_response(seq: u32, result: u8, info: Option<&firmware::ImageInfo>) -> CtrlMsg {
    let mut msg =
        CtrlMsg::new(MsgType::IMAGE_DATA_RESP, seq).add_element(BaseElem::ResultCode(result));
    if let Some(info) = info {
        msg = msg.add_elem(MsgElemType::IMAGE_INFO, &info.encode());
    }
    msg
}

/// Transmit one Image Data block. `pending_seq` records the request sequence so
/// a stale Image Data Response cannot advance the transfer.
async fn send_image_block(
    capdtls: &mut connection::CapwapDtls,
    ctx: &mut WtpContext,
    fw_upgrade: &mut firmware::FirmwareUpgrade,
    profile: vendor::profile::VendorProfile,
    peer: SocketAddr,
    blk: &firmware::ImageDataBlock,
) -> Result<()> {
    let mut dl = CtrlMsg::new(MsgType::IMAGE_DATA_REQ, ctx.next_seq())
        .add_elem(MsgElemType::IMAGE_DATA, &blk.encode());
    // AC100 repeats the size/MD5 in every Image Data Request (its
    // `apupd_image_request_create` 0x538df8 adds element 26 alongside 24). The
    // AX60 rejects any element other than 24 in an Image Data Request
    // (`sub_249A8` -> "Unrecognized Message Element"), so H3C gets only 24.
    if profile != vendor::profile::VendorProfile::H3c {
        if let Some(info) = fw_upgrade.info.as_ref() {
            dl = dl.add_elem(MsgElemType::IMAGE_INFO, &info.encode());
        }
    }
    let buf = dl.encode_for(frame(profile));
    capdtls.write(&buf).await?;
    fw_upgrade.pending_seq = Some(dl.hdr.seq_num);
    ctx.set_last_sent(&dl, buf);
    info!(
        "[>] to {}: image data block ({}B) sent",
        peer,
        blk.data.len()
    );
    Ok(())
}

/// Answer a WTP Image Data Request: the Image Data Response (RFC 5415 9.1.2),
/// then the first block of the transfer.
///
/// The M60 AC answers with the Result Code alone on both upgrade entries
/// (`CWAssembleImageDataResponseByAC` is called with no image information from
/// `ACEnterImageData` and `ACEnterRun`), so H3C gets no Image Information
/// element. Its AX60 then asks for the blocks and flashes the image itself.
async fn start_image_transfer(
    capdtls: &mut connection::CapwapDtls,
    ctx: &mut WtpContext,
    fw_upgrade: &mut firmware::FirmwareUpgrade,
    profile: vendor::profile::VendorProfile,
    peer: SocketAddr,
    seq: u32,
) -> Result<()> {
    let info = if profile == vendor::profile::VendorProfile::H3c {
        None
    } else {
        fw_upgrade.info.clone()
    };
    let resp = image_data_response(seq, 0, info.as_ref());
    let buf = resp.encode_for(frame(profile));
    capdtls.write(&buf).await?;
    ctx.set_last_sent(&resp, buf);
    match &info {
        Some(i) => info!(
            "[>] to {}: image data resp (size {}, MD5 advertised)",
            peer, i.file_size
        ),
        None => info!("[>] to {}: image data resp (result code only)", peer),
    }
    // The AX60 reads datagrams itself while waiting for its request's answer
    // (WTP.dis `sub_15CB0`), so a block written in the same burst is consumed by
    // that wait and never reaches the Image Data state. The M60 AC leaves that
    // gap naturally by sending the first block on its next state tick.
    if profile == vendor::profile::VendorProfile::H3c {
        tokio::time::sleep(Duration::from_millis(FIRST_BLOCK_DELAY_MS)).await;
    }
    if let Some(blk) = fw_upgrade.current().cloned() {
        send_image_block(capdtls, ctx, fw_upgrade, profile, peer, &blk).await?;
    }
    Ok(())
}

/// Transmit one Huawei image piece using the new 8-byte header and the
/// vendor TLV 0x19f that selects it.
async fn send_huawei_image_piece(
    capdtls: &mut connection::CapwapDtls,
    ctx: &mut WtpContext,
    fw_upgrade: &mut firmware::FirmwareUpgrade,
    profile: vendor::profile::VendorProfile,
    peer: SocketAddr,
    index: u32,
    blk: &firmware::ImageDataBlock,
) -> Result<()> {
    let tail = blk.data_type == firmware::ImageDataType::Eof;
    let dl = vendor::huawei::image_piece_request(ctx.next_seq(), tail, index, &blk.data);
    let buf = dl.encode_for(frame(profile));
    capdtls.write(&buf).await?;
    fw_upgrade.pending_seq = Some(dl.hdr.seq_num);
    ctx.set_last_sent(&dl, buf);
    info!(
        "[>] to {}: Huawei image piece {} ({}{}B)",
        peer,
        index,
        if tail { "tail, " } else { "" },
        blk.data.len()
    );
    Ok(())
}

/// Handle an Image Data Request from a Huawei AP: continue/progress reports,
/// asynchronous update-result reports, and the initial image request that is
/// answered with the AC-mode configuration response followed by piece 0.
#[allow(clippy::too_many_arguments)]
async fn handle_huawei_image_data_req(
    capdtls: &mut connection::CapwapDtls,
    ctx: &mut WtpContext,
    fw_upgrade: &mut firmware::FirmwareUpgrade,
    huawei_fw: &mut Option<HuaweiFwInfo>,
    huawei_piece_index: &mut u32,
    fw_record_id: &mut Option<i64>,
    fw: &firmware::FirmwareStore,
    profile: vendor::profile::VendorProfile,
    peer: SocketAddr,
    seq: u32,
    msg: &CtrlMsg,
) -> Result<()> {
    if fw_upgrade.state == firmware::UpgradeState::Done {
        debug!(
            "[<] from {}: Huawei image data req after update completion ignored",
            peer
        );
        return Ok(());
    }
    let tlvs = vendor::huawei::message_private_tlvs(msg);
    if let Some((_, value)) = tlvs
        .iter()
        .find(|(tag, _)| *tag == vendor::huawei::SUB_TLV_UPDATE_RESULT)
    {
        let code = match value.as_slice() {
            [a, b, c, d, ..] => u32::from_be_bytes([*a, *b, *c, *d]),
            [a] => u32::from(*a),
            _ => 1,
        };
        info!("[<] from {}: Huawei update result {}", peer, code);
        if code == 0 {
            if let Some(id) = fw_record_id.take() {
                let _ = fw.mark_done(id);
            }
            if fw_upgrade.state != firmware::UpgradeState::Done {
                if ctx.state == WtpState::Run {
                    let name = fw_upgrade
                        .image_id
                        .as_ref()
                        .map(|id| id.name.clone())
                        .unwrap_or_else(|| RESET_IMAGE_NAME.to_vec());
                    let reset = vendor::huawei::reset_request(ctx.next_seq(), &name);
                    let buf = reset.encode_for(frame(profile));
                    capdtls.write(&buf).await?;
                    ctx.set_last_sent(&reset, buf);
                    fw_upgrade.reset_sent();
                    logx::firmware(format!(
                        "Huawei update verified by {}; reset requested",
                        peer
                    ));
                } else {
                    // In the join-time ImageData state the AP reboots itself
                    // after verifying the image; Reset Request is only honoured
                    // in Run state.
                    fw_upgrade.finish();
                    logx::firmware(format!(
                        "Huawei update verified by {}; AP will restart itself",
                        peer
                    ));
                }
            }
        } else {
            warn!("[!] from {}: Huawei update failed (result {})", peer, code);
            logx::firmware(format!(
                "Huawei firmware update on {} failed (result {})",
                peer, code
            ));
            fw_upgrade.abort();
            ctx.last_sent = None;
        }
        return Ok(());
    }
    if let Some((_, value)) = tlvs
        .iter()
        .find(|(tag, _)| *tag == vendor::huawei::SUB_TLV_PATCH_VERSION)
    {
        let version = String::from_utf8_lossy(value)
            .trim_matches('\0')
            .trim()
            .to_string();
        info!(
            "[<] from {}: Huawei patch version report: {}",
            peer, version
        );
    }
    let has_image_id = msg.find_elems(MsgElemType::IMAGE_ID).next().is_some();
    if !has_image_id {
        if tlvs
            .iter()
            .any(|(tag, _)| *tag == vendor::huawei::SUB_TLV_UPDATE_CONTINUE)
        {
            debug!("[<] from {}: Huawei upgrade continue", peer);
        } else if tlvs
            .iter()
            .any(|(tag, _)| *tag == vendor::huawei::SUB_TLV_PROGRESS)
        {
            debug!("[<] from {}: Huawei update progress report", peer);
        } else if tlvs
            .iter()
            .any(|(tag, _)| *tag == vendor::huawei::SUB_TLV_MOD_INFO)
        {
            debug!("[<] from {}: Huawei module info report", peer);
        } else {
            debug!(
                "[<] from {}: Huawei image data req without Image Identifier",
                peer
            );
        }
        return Ok(());
    }
    let Some(hw) = huawei_fw.clone() else {
        warn!(
            "[!] from {}: Huawei image request without an active image",
            peer
        );
        return Ok(());
    };
    if fw_upgrade.session.is_none() {
        warn!(
            "[!] from {}: Huawei image request without loaded image bytes",
            peer
        );
        return Ok(());
    }
    let starting = fw_upgrade.state == firmware::UpgradeState::Announced;
    if starting {
        fw_upgrade.start_download();
        *huawei_piece_index = 0;
    }
    if fw_record_id.is_none() {
        if let Some(info) = fw_upgrade.info.as_ref() {
            let mac = ctx.mac.unwrap_or([0; 6]);
            match fw.record_start(&mac, &hw.file_name, info.file_size, &info.hash) {
                Ok(rid) => *fw_record_id = Some(rid),
                Err(e) => warn!("[!] firmware record start failed: {}", e),
            }
        }
    }
    let info = match fw_upgrade.info.as_ref() {
        Some(info) => info.clone(),
        None => return Ok(()),
    };
    let resp = vendor::huawei::image_data_response_config(seq, &info, &hw.file_name);
    let buf = resp.encode_for(frame(profile));
    capdtls.write(&buf).await?;
    ctx.set_last_sent(&resp, buf);
    info!(
        "[>] to {}: Huawei {} image {} (base {}) data resp (size {}, MD5 advertised, file {})",
        peer,
        hw.kind.as_str(),
        hw.version,
        if hw.base_version.is_empty() {
            "-"
        } else {
            hw.base_version.as_str()
        },
        info.file_size,
        hw.file_name
    );
    if starting {
        if ctx.state != WtpState::Run {
            ctx.state = WtpState::ImageData;
            info!("[>] to {}: state -> ImageData", peer);
        }
        tokio::time::sleep(Duration::from_millis(FIRST_BLOCK_DELAY_MS)).await;
    }
    if let Some(blk) = fw_upgrade.current().cloned() {
        send_huawei_image_piece(
            capdtls,
            ctx,
            fw_upgrade,
            profile,
            peer,
            *huawei_piece_index,
            &blk,
        )
        .await?;
    }
    Ok(())
}

/// Handle an Image Data Response for a Huawei piece: 0 acknowledges the piece,
/// 4 on a patch tail means the AP accepted the patch and loads it
/// asynchronously (it reports the result in a later message).
async fn handle_huawei_image_data_resp(
    capdtls: &mut connection::CapwapDtls,
    ctx: &mut WtpContext,
    fw_upgrade: &mut firmware::FirmwareUpgrade,
    huawei_fw: &Option<HuaweiFwInfo>,
    huawei_piece_index: &mut u32,
    profile: vendor::profile::VendorProfile,
    peer: SocketAddr,
    seq: u32,
    msg: &CtrlMsg,
) -> Result<()> {
    if fw_upgrade.state == firmware::UpgradeState::Done {
        debug!(
            "[<] from {}: Huawei image data resp after completion ignored",
            peer
        );
        return Ok(());
    }
    if fw_upgrade.pending_seq != Some(seq) || fw_upgrade.inflight.is_none() {
        debug!(
            "[<] from {}: Huawei image data resp does not ack the in-flight piece",
            peer
        );
        return Ok(());
    }
    let code = vendor::huawei::result_code_be(msg).unwrap_or(0xff);
    if code == 0 {
        fw_upgrade.pending_seq = None;
        fw_upgrade.complete_block();
        *huawei_piece_index = huawei_piece_index.saturating_add(1);
        if let Some(blk) = fw_upgrade.current().cloned() {
            send_huawei_image_piece(
                capdtls,
                ctx,
                fw_upgrade,
                profile,
                peer,
                *huawei_piece_index,
                &blk,
            )
            .await?;
        } else {
            // The AP verifies the image asynchronously and reports the result
            // in a later message; reset only after a successful result report.
            ctx.last_sent = None;
            logx::firmware(format!(
                "Huawei image transfer to {} complete; awaiting AP verification",
                peer
            ));
        }
    } else if code == 4 {
        let patch_tail = fw_upgrade
            .inflight
            .as_ref()
            .is_some_and(|b| b.data_type == firmware::ImageDataType::Eof)
            && huawei_fw
                .as_ref()
                .is_some_and(|h| h.kind == firmware::FirmwareKind::Patch);
        if patch_tail {
            fw_upgrade.pending_seq = None;
            fw_upgrade.complete_block();
            ctx.last_sent = None;
            logx::firmware(format!(
                "Huawei patch accepted by {}; awaiting asynchronous patch load",
                peer
            ));
        } else {
            warn!(
                "[!] from {}: Huawei image piece paused (result 4); retrying",
                peer
            );
            // Keep the in-flight piece and last_sent so the retransmission
            // timer resends it.
        }
    } else {
        warn!(
            "[!] from {}: Huawei image data rejected (result {})",
            peer, code
        );
        logx::firmware(format!(
            "Huawei firmware transfer to {} aborted (result {})",
            peer, code
        ));
        fw_upgrade.abort();
        ctx.last_sent = None;
    }
    Ok(())
}

async fn handle_session(
    peer: SocketAddr,
    profile: vendor::profile::VendorProfile,
    mut rx: mpsc::Receiver<Vec<u8>>,
    socket: Arc<UdpSocket>,
    config: Arc<rtc_dtls::config::HandshakeConfig>,
    plaintext: bool,
    devices: Arc<device::DeviceStore>,
    radios: Arc<radio::RadioStore>,
    stations: Arc<station::StationStore>,
    fw: Arc<firmware::FirmwareStore>,
    fw_policy: Arc<firmware::FirmwarePolicy>,
    upgrade: Arc<firmware::UpgradeRegistry>,
    cfg_update: Arc<config::ConfigUpdateRegistry>,
    wtp_cmd: Arc<wtpcmd::WtpCmdRegistry>,
    wcfg: Arc<wcfg::WirelessConfigStore>,
    features: Arc<capability::registry::FeatureRegistry>,
    roaming_policy: Arc<roaming::RoamingPolicyStore>,
    dot1x: Arc<security::creds::Dot1xStore>,
    ac_ip: Ipv4Addr,
    h3c: settings::H3cSettings,
    bootstrap_peers: Arc<Mutex<HashMap<IpAddr, Instant>>>,
) -> Result<()> {
    let local_addr = socket.local_addr()?;
    let mut capdtls = if plaintext {
        connection::CapwapDtls::new_plain(peer, socket)
    } else {
        connection::CapwapDtls::new(local_addr, peer, socket, config)
    };
    let mut handshake_logged = false;

    // Vendor form for the configuration message families (Configuration Status
    // Response, Configuration Update Request, Reset Request, Clear
    // Configuration Request), detected from this device's Discovery/Join Request.
    if profile != vendor::profile::VendorProfile::H3c {
        info!("[!] with {}: vendor profile {:?} active", peer, profile);
    }

    let mut ctx = WtpContext::new(peer);
    // The peer's framing decides the Sequence Number width (and its wrap).
    ctx.frame = frame(profile);
    // Session-scoped state for configuration push-down tracking and the
    // firmware Image Data transfer exchange.
    let mut cfg_status = config::ConfigStatus::new();
    let mut fw_upgrade = firmware::FirmwareUpgrade::new();
    let mut fw_record_id: Option<i64> = None;
    let mut huawei_fw: Option<HuaweiFwInfo> = None;
    let mut huawei_piece_index: u32 = 0;
    // Management-plane firmware trigger: the web/API layer pushes an UpgradeCmd
    // keyed by WTP MAC (via `upgrade`); we register after the join identifies
    // the MAC and act on a Start command by running the Image Data download.
    let (upgrade_tx, mut upgrade_rx) = mpsc::channel::<firmware::UpgradeCmd>(8);
    // Management-plane configuration trigger: the web/API layer pushes a
    // ConfigUpdateCmd keyed by WTP MAC; we register after the join identifies the
    // MAC and act on a Push command by sending a Configuration Update Request.
    let (cfg_update_tx, mut cfg_update_rx) = mpsc::channel::<config::ConfigUpdateCmd>(8);
    // Management-plane WTP command trigger (Reset / Disable / ReleaseClient),
    // registered after the join identifies the MAC.
    let (wtp_cmd_tx, mut wtp_cmd_rx) = mpsc::channel::<wtpcmd::WtpCmd>(8);
    // UI-issued command awaiting its WTP response; a firmware-driven reset is
    // tracked separately by `fw_upgrade`/`fw_record_id`.
    let mut pending_cmd: Option<wtpcmd::WtpCmd> = None;
    // H3C Run-state upgrade: the Reset Request is deferred and repeated (see
    // RESET_DELAY / RESET_RETRY); a successful reset ends the session.
    let mut reset_due: Option<Instant> = None;
    let mut reset_attempts: u32 = 0;
    // PSK bootstrap: delivered in the Change State Event Response, then a
    // deferred Reset Request makes the WTP reconnect over PSK DTLS.
    let mut psk_provision_pending = false;
    let mut psk_reset_due: Option<Instant> = None;
    let mut psk_reset_attempts: u32 = 0;

    loop {
        let retrans_duration = ctx
            .last_sent
            .as_ref()
            .filter(|last| MsgType::is_request(last.msg_type))
            .map(|last| {
                ctx.retrans_interval_for(last.retry_count)
                    .saturating_sub(last.send_time.elapsed())
            })
            .unwrap_or(Duration::from_secs(60));
        let idle_duration = ctx.echo_interval.saturating_sub(ctx.last_seen.elapsed());
        // Also wake in time to send the next keep-alive Echo Request in Run state.
        let next_echo = ctx
            .echo_interval
            .saturating_sub(ctx.last_echo_sent.elapsed());
        // Also wake in time to release the next serialized vendor push frame if
        // the WTP's reply does not arrive.
        let next_push = if ctx.push_queue.is_empty() {
            Duration::from_secs(60)
        } else {
            ctx.push_last_sent.map_or(Duration::ZERO, |t| {
                PUSH_REPLY_TIMEOUT.saturating_sub(t.elapsed())
            })
        };
        // Also wake in time for a deferred H3C Run-state reset.
        let next_reset = reset_due
            .map(|at| at.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_secs(60));
        // Also wake in time for the post-PSK-provisioning reset.
        let next_psk_reset = psk_reset_due
            .map(|at| at.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_secs(60));
        let mut sleep_duration = std::cmp::min(
            retrans_duration,
            std::cmp::min(
                idle_duration,
                std::cmp::min(
                    next_echo,
                    std::cmp::min(next_push, std::cmp::min(next_reset, next_psk_reset)),
                ),
            ),
        );
        // Keep the DTLS retransmit timer ahead of the sleep, so handshake
        // flights are resent even while no CAPWAP message is due.
        if let Some(t) = capdtls.next_timeout() {
            sleep_duration = sleep_duration.min(t.saturating_duration_since(Instant::now()));
        }
        if sleep_duration.is_zero() {
            sleep_duration = Duration::from_millis(1);
        }

        // RFC 5415 4.5.3: one Request at a time. The management triggers below
        // are gated so a new Request waits for the pending one's Response.
        let outstanding = ctx.has_outstanding_request();

        tokio::select! {
            maybe_pkt = rx.recv() => {
                // Channel closed: the dispatcher replaced this session.
                let Some(pkt) = maybe_pkt else {
                    info!("[*] with {}: session channel closed, ending", peer);
                    return Ok(());
                };
                let app_datas = capdtls.feed(&pkt).await?;
                if !plaintext && capdtls.handshake_complete() && !handshake_logged {
                    handshake_logged = true;
                    info!("[!] with {}: dtls handshake done", peer);
                }
                for app_data in app_datas {
                    let n = app_data.len();
                    if n < 16 { continue }
                    ctx.keep_alive();
                    // Liveness for the management plane: any control traffic from
                    // this WTP counts as online. The in-memory timestamp avoids a
                    // database write per (TP-Link: 2 s) keep-alive.
                    if let Some(mac) = ctx.mac {
                        devices.mark_live(mac);
                    }

                    let msg = match CtrlMsg::decode(frame(profile), &app_data[8..n]) {
                        Ok(m) => m,
                        // A frame below the control-header minimum is not fatal:
                        // logging and carrying on keeps the session (and its
                        // applied config) alive instead of tearing the control
                        // channel down. Zero-element keepalives (the 19B ECHO_REQ)
                        // decode cleanly through parse_hdr.
                        Err(e) => {
                            warn!("[?] ctrl decode: {e} ({n}B); keep session");
                            continue;
                        }
                    };
                    debug!("[?] ctrl payload:\n{:?}", &app_data[8..n]);
                    let seq = msg.hdr.seq_num;
                    let m_type = msg.hdr.msg_type;

                    // Elements begin after the 8-byte base header plus the framed
                    // control header (RFC: 16; H3C: 19).
                    let elem_off = 8 + frame(profile).elem_off();
                    let elems = if let Some(schema) = capwap::MSG_SCHEMAS.get(&m_type) {
                        // Lenient: H3C AX60 packs many vendor/extra elements
                        // (30, and private IDs 45-131) that the RFC schema does
                        // not declare; unknown ones are kept as `Unknown`.
                        match schema.validate_lenient(m_type, &app_data[elem_off..n]) {
                            Ok(e) => e,
                            Err(e) => {
                                error!("[!] from {}: validation failed: {}", peer, e);
                                // A Response carrying an error code could be sent back to the WTP here.
                                continue;
                            }
                        }
                    } else {
                        debug!("[?] from {}: unknown msg type {}", peer, m_type);
                        continue;
                    };

                    // RFC 5415 4.5.3: replay the cached Response for a repeated
                    // Request, ignore an older one, process a newer one. Ordering
                    // is over the framing's counter width (RFC 256, H3C 2^32).
                    // The AX60 channel-utilization report carries a fixed sequence
                    // on every retransmission (WTP.dis 0x2c5a4), so it is exempt
                    // from the ordering check and handled once per arrival.
                    if MsgType::is_request(m_type) && m_type != vendor::h3c::WTP_CHAN_UTIL_REQ {
                        if let Some(last) = ctx.last_req_seq {
                            if seq == last {
                                match ctx.last_resp_buf.clone() {
                                    Some(buf) => {
                                        info!("[<] from {}: duplicate request (seq {}), replaying cached response", peer, seq);
                                        capdtls.write(&buf).await?;
                                    }
                                    None => debug!("[<] from {}: duplicate request (seq {}) with no cached response", peer, seq),
                                }
                                continue;
                            }
                            if capwap::seq_is_older(seq, last, frame(profile)) {
                                info!("[<] from {}: stale request (seq {} older than {}), ignored", peer, seq, last);
                                continue;
                            }
                        }
                        ctx.last_req_seq = Some(seq);
                        ctx.last_resp_buf = None;
                    }

                    // RFC 5415 4.5.3: record each Response as handled, so its
                    // retransmission does not re-run the state machine.
                    if MsgType::is_response(m_type) {
                        if ctx.last_resp_done == Some((seq, m_type)) {
                            debug!("[<] from {}: duplicate response (seq {}), discarded", peer, seq);
                            continue;
                        }
                        ctx.last_resp_done = Some((seq, m_type));
                    }

                    if MsgType::is_response(m_type) {
                        if let Some(last) = ctx.last_sent.as_ref().filter(|l| l.seq == seq && MsgType::is_request(l.msg_type)) {
                            info!("[<] from {}: received response for {:?} (seq {})", peer, last.msg_type, seq);
                            // On success clear the pushed config tags from the
                            // outstanding set; on a non-zero Result Code keep them
                            // pending.
                            if last.msg_type == MsgType::CONFIG_UPDATE_REQ {
                                match vendor::h3c::ConfigUpdateResp::decode(&msg) {
                                    Ok(r) if r.is_success() => {
                                        cfg_status.mark_acked(cfg_status.pending().collect::<Vec<u16>>());
                                        info!("[<] from {}: configuration update acked", peer);
                                    }
                                    Ok(r) => warn!(
                                        "[!] from {}: configuration update rejected (result {})",
                                        peer, r.result_code
                                    ),
                                    Err(e) => warn!(
                                        "[!] from {}: configuration update response undecodable: {e}",
                                        peer
                                    ),
                                }
                            }
                            ctx.last_sent = None;
                        }
                    }

                    match (ctx.state, m_type) {
                        (WtpState::Join, MsgType::JOIN_REQ) => {
                            info!("[<] from {}: join req (seq {})", peer, seq);
                            let mut hw_ver: Option<String> = None;
                            let mut sw_ver: Option<String> = None;
                            if let Some(CwElem::WtpDescriptor { hardware, software }) = elems.get(&MsgElemType::WTP_DESCRIPTOR).and_then(|v| v.first()) {
                                info!("[*] wtp hw: {:08x}, sw: {:08x}", hardware, software);
                                ctx.hardware_version = *hardware;
                                ctx.software_version = *software;
                                hw_ver = Some(format!("{:08x}", hardware));
                                sw_ver = Some(format!("{:08x}", software));
                            }
                            // H3C's descriptor is not the RFC two-u32 form: its
                            // first byte is the hardware revision (AX60: 2, shown
                            // as VER.B), and the human versions ride private
                            // elements 0x40 (release, e.g. SWBA1B0V100R010 ->
                            // R010) and 0x3D (build, SWBA1B0V100D017 -> D017).
                            // The model itself stays the Board Data name
                            // (SWBA1B0). Override the generic 8-hex reading.
                            if profile == vendor::profile::VendorProfile::H3c {
                                if let Some(body) = msg
                                    .find_elems(MsgElemType::WTP_DESCRIPTOR)
                                    .next()
                                    .map(|e| e.data.as_slice())
                                {
                                    if let Some(hw) = vendor::h3c::descriptor_hardware_version(body) {
                                        hw_ver = Some(hw.to_string());
                                    }
                                }
                                sw_ver = msg
                                    .find_elems(vendor::h3c::ELEM_RELEASE_VERSION)
                                    .next()
                                    .and_then(|e| vendor::h3c::short_version(&e.data))
                                    .or_else(|| {
                                        msg.find_elems(vendor::h3c::ELEM_BUILD_VERSION)
                                            .next()
                                            .and_then(|e| vendor::h3c::short_version(&e.data))
                                    })
                                    .or(sw_ver);
                                info!(
                                    "[*] h3c versions: hw {}, sw {}",
                                    hw_ver.as_deref().unwrap_or("-"),
                                    sw_ver.as_deref().unwrap_or("-")
                                );
                            }
                            // TP-Link reports the binary codes in the RFC-shaped
                            // descriptor; the vendor records inside the same
                            // element carry the human versions AC100 displays
                            // (hardware "2.0", software "1.0.4"), and the model
                            // record (private 81) carries the model name.
                            let mut model: Option<String> = None;
                            if profile == vendor::profile::VendorProfile::TpLink {
                                if let Some(body) = msg
                                    .find_elems(MsgElemType::WTP_DESCRIPTOR)
                                    .next()
                                    .map(|e| e.data.as_slice())
                                {
                                    if let Some(v) = vendor::tplink::parse_descriptor_versions(body) {
                                        if v.hardware.is_some() {
                                            hw_ver = v.hardware;
                                        }
                                        if v.software.is_some() {
                                            sw_ver = v.software;
                                        }
                                    }
                                }
                                model = msg
                                    .find_elems(MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
                                    .filter_map(|e| vendor::tplink::parse_model_info(&e.data))
                                    .next();
                            }
                            // Huawei packs the software/hardware versions into
                            // vendor-prefixed records inside WTP Descriptor.
                            if profile == vendor::profile::VendorProfile::Huawei {
                                if let Some(body) = msg
                                    .find_elems(MsgElemType::WTP_DESCRIPTOR)
                                    .next()
                                    .map(|e| e.data.as_slice())
                                {
                                    if let Some(v) = vendor::huawei::parse_wtp_descriptor(body) {
                                        if v.hardware.is_some() {
                                            hw_ver = v.hardware;
                                        }
                                        if v.software.is_some() {
                                            sw_ver = v.software;
                                        }
                                        if model.is_none() {
                                            model = v.model;
                                        }
                                    }
                                }
                            }
                            if model.is_none() {
                                model = wtp_model_from_elems(&elems);
                            }
                            // Persist device learned from the join exchange (keyed by MAC).
                            let mut join_image: Option<Vec<u8>> = None;
                            let mut join_version: Option<String> = None;
                            if let Some(mac) = wtp_mac_from_elems(&elems, profile) {
                                ctx.mac = Some(mac);
                                devices.mark_live(mac);
                                let ip = peer.ip().to_string();
                                let created = devices.register(mac, Some(&ip), sw_ver.as_deref(), None, None, "registered")?;
                                devices.set_identity(
                                    mac,
                                    Some(profile.vendor_name()),
                                    model.as_deref(),
                                    hw_ver.as_deref(),
                                    None,
                                )?;
                                logx::device(format!(
                                    "WTP {} {} (ip {})",
                                    device::mac_to_str(mac),
                                    if created { "registered" } else { "seen" },
                                    ip,
                                ));
                                // First contact / unapproved WTPs are refused until
                                // the admin confirms them in the management UI; the
                                // WTP keeps retrying and joins once approved.
                                let approved = devices.get(mac)?.map(|d| d.approved).unwrap_or(false);
                                if !approved {
                                    let resp_msg = profile.join_response(seq, ac_ip, b"miniac", false);
                                    let resp_buf = resp_msg.encode_for(frame(profile));
                                    capdtls.write(&resp_buf).await?;
                                    logx::device(format!(
                                        "WTP {} refused: pending approval",
                                        device::mac_to_str(mac)
                                    ));
                                    return Ok(());
                                }
                                // Plaintext bootstrap session of an approved WTP:
                                // the PSK is issued when the Change State Event
                                // Response is built, so a WTP that drops before
                                // reaching Run stays on the bootstrap path.
                                if plaintext && profile.supports_psk_bootstrap() {
                                    psk_provision_pending = true;
                                    logx::device(format!(
                                        "WTP {} approved; PSK will be provisioned in the Change State Event Response",
                                        device::mac_to_str(mac)
                                    ));
                                }
                                // Advertise this session so the web plane can
                                // trigger firmware upgrades for this WTP.
                                upgrade.register(mac, upgrade_tx.clone());
                                cfg_update.register(mac, cfg_update_tx.clone());
                                wtp_cmd.register(mac, wtp_cmd_tx.clone());
                                // H3C join-time entry (M60 `ACEnterJoin`) and the
                                // RGOS equivalent: an image queued for an offline
                                // WTP is announced in the Join Response (element 25
                                // is `may` there), so this WTP downloads it before
                                // taking any configuration instead of from the Run
                                // state.
                                if matches!(
                                    profile,
                                    vendor::profile::VendorProfile::H3c
                                        | vendor::profile::VendorProfile::Ruijie
                                        | vendor::profile::VendorProfile::Huawei
                                ) {
                                    if !fw_policy.update_on_join() {
                                        // Startup updates are opt-in: a power
                                        // restore must not start every AP's
                                        // download at once.
                                        debug!("[*] join: startup firmware update disabled, no image announced");
                                    } else if let Some(id) = upgrade.take_pending(mac) {
                                        match fw.get_image(id) {
                                            Ok(Some(img)) => match fw.load_image_bytes(id) {
                                                Ok(Some(bytes)) => {
                                                    let is_huawei = profile
                                                        == vendor::profile::VendorProfile::Huawei;
                                                    let patch_ok = !is_huawei
                                                        || !img.is_patch()
                                                        || sw_ver.as_deref().is_some_and(|sw| {
                                                            firmware::patch_base_matches(&img, sw)
                                                        });
                                                    if is_huawei && img.is_patch() {
                                                        if !patch_ok {
                                                            warn!(
                                                                "[!] queued patch {} does not match {} software {}",
                                                                img.version,
                                                                device::mac_to_str(mac),
                                                                sw_ver.as_deref().unwrap_or("unknown")
                                                            );
                                                        } else {
                                                            // Patches are applied in Run state via
                                                            // Config Update private TLV 0x1a5.
                                                            upgrade.trigger(
                                                                mac,
                                                                firmware::UpgradeCmd::Start {
                                                                    image: bytes,
                                                                    name: img.file_name.clone(),
                                                                    version: img.version.clone(),
                                                                    kind: img.kind,
                                                                    base_version: img.base_version.clone(),
                                                                },
                                                            );
                                                            logx::firmware(format!(
                                                                "patch {} queued for {} to be applied in Run state",
                                                                img.stored_path,
                                                                device::mac_to_str(mac)
                                                            ));
                                                        }
                                                    } else if is_huawei {
                                                        // Full Huawei images are advertised in the
                                                        // Join Response (Image Identifier + BiosInfo).
                                                        let name = img.version.clone().into_bytes();
                                                        fw_upgrade.announce(
                                                            bytes,
                                                            HUAWEI_IMAGE_BLOCK_SIZE,
                                                            firmware::ImageIdentifier {
                                                                vendor_id: vendor::huawei::VENDOR_ID,
                                                                name: name.clone(),
                                                            },
                                                        );
                                                        huawei_fw = Some(HuaweiFwInfo {
                                                            kind: img.kind,
                                                            file_name: img.file_name.clone(),
                                                            version: img.version.clone(),
                                                            base_version: img.base_version.clone(),
                                                        });
                                                        huawei_piece_index = 0;
                                                        join_version = Some(img.version.clone());
                                                        join_image = Some(name);
                                                        logx::firmware(format!(
                                                            "firmware {} announced to {} in the join response",
                                                            img.stored_path,
                                                            device::mac_to_str(mac)
                                                        ));
                                                    } else {
                                                        let name = img.file_name.clone().into_bytes();
                                                        fw_upgrade.announce(
                                                            bytes,
                                                            IMAGE_BLOCK_SIZE,
                                                            firmware::ImageIdentifier {
                                                                vendor_id: vendor::h3c::IMAGE_ID_PREFIX,
                                                                name: name.clone(),
                                                            },
                                                        );
                                                        join_version = Some(img.version.clone());
                                                        join_image = Some(name);
                                                        logx::firmware(format!(
                                                            "firmware {} announced to {} in the join response",
                                                            img.stored_path,
                                                            device::mac_to_str(mac)
                                                        ));
                                                    }
                                                }
                                                Ok(None) => warn!(
                                                    "[!] queued image {} missing from disk",
                                                    img.stored_path
                                                ),
                                                Err(e) => warn!(
                                                    "[!] cannot read queued image {}: {}",
                                                    img.stored_path, e
                                                ),
                                            },
                                            Ok(None) => {
                                                warn!("[!] queued image {} no longer catalogued", id)
                                            }
                                            Err(e) => {
                                                warn!("[!] queued image {} lookup failed: {}", id, e)
                                            }
                                        }
                                    }
                                } else if fw_policy.update_on_join() {
                                    // Profiles without a join-time image carrier
                                    // pick up a queued upgrade once the session
                                    // reaches Run through the upgrade channel.
                                    if let Some(id) = upgrade.take_pending(mac) {
                                        match fw.get_image(id) {
                                            Ok(Some(img)) => match fw.load_image_bytes(id) {
                                                Ok(Some(bytes)) => {
                                                    upgrade.trigger(
                                                        mac,
                                                        firmware::UpgradeCmd::Start {
                                                            image: bytes,
                                                            name: img.file_name.clone(),
                                                            version: img.version.clone(),
                                                            kind: img.kind,
                                                            base_version: img.base_version.clone(),
                                                        },
                                                    );
                                                    logx::firmware(format!(
                                                        "firmware {} queued for {} to be announced in Run state",
                                                        img.stored_path,
                                                        device::mac_to_str(mac)
                                                    ));
                                                }
                                                Ok(None) => warn!(
                                                    "[!] queued image {} missing from disk",
                                                    img.stored_path
                                                ),
                                                Err(e) => warn!(
                                                    "[!] cannot read queued image {}: {}",
                                                    img.stored_path, e
                                                ),
                                            },
                                            Ok(None) => {
                                                warn!("[!] queued image {} no longer catalogued", id)
                                            }
                                            Err(e) => {
                                                warn!("[!] queued image {} lookup failed: {}", id, e)
                                            }
                                        }
                                    }
                                }
                            } else {
                                debug!("[*] join: no WTP Board Data MAC present");
                            }
                            // response
                            // The H3C join form keeps the AX60-specific element
                            // set (the tag-10 value must be the 6-byte AC IPv4
                            // entry; WTP.dis 0x23754 counts entries and re-parses
                            // each at 0x1df5c). The RFC / TP-Link form uses the
                            // standards-shaped builder.
                            let resp_msg = match (join_image.as_deref(), profile) {
                                (Some(name), vendor::profile::VendorProfile::H3c) => {
                                    vendor::h3c::join_response_with_image(seq, ac_ip, name)
                                }
                                (Some(name), vendor::profile::VendorProfile::Ruijie) => {
                                    vendor::ruijie::join_response_with_image(
                                        seq,
                                        ac_ip,
                                        b"miniac",
                                        join_version.as_deref().unwrap_or_default(),
                                        &String::from_utf8_lossy(name),
                                    )
                                }
                                (Some(name), vendor::profile::VendorProfile::Huawei) => {
                                    let version = String::from_utf8_lossy(name);
                                    vendor::huawei::join_response_with_image(
                                        seq,
                                        ac_ip,
                                        b"miniac",
                                        true,
                                        Some(version.as_ref()),
                                    )
                                }
                                _ => profile.join_response(seq, ac_ip, b"miniac", true),
                            };
                            let resp_buf = resp_msg.encode_for(frame(profile));
                            capdtls.write(&resp_buf).await?;
                            ctx.set_last_sent(&resp_msg, resp_buf);

                            ctx.state = WtpState::Configure;
                            info!(
                                "[>] to {}: join resp sent{}, state -> Configure",
                                peer,
                                if join_image.is_some() {
                                    " (image identifier announced)"
                                } else {
                                    ""
                                }
                            );
                        }

                        (WtpState::Configure, MsgType::CONFIG_STATUS_REQ) => {
                            info!("[<] from {}: config status req (seq {})", peer, seq);
                            // Decode the WTP-reported name, radio operational states
                            // and declared radios (vendor::h3c::ConfigStatusReq). The
                            // AX60 reports each radio as admin_state=1 (Disabled) in
                            // its Config Status Request, and its apply chain silently
                            // skips WLAN/SSID config for radios that stay disabled --
                            // so the AC must turn them on by echoing a
                            // RADIO_ADMIN_STATE element with admin_state=0 before any
                            // per-radio WLAN config can take effect.
                            let req = vendor::h3c::ConfigStatusReq::parse(&msg);
                            if let Some(name) = &req.wtp_name {
                                ctx.name = name.clone();
                                info!("[*] WTP Name updated: {}", ctx.name);
                            }
                            for (radio_id, state) in &req.radio_op_states {
                                info!("[*] Radio ID: {}, Operational State: {}", radio_id, state);
                            }
                            let mut declared_radios = req.declared_radios;
                            if declared_radios.is_empty() {
                                info!("[*] no RADIO_ADMIN_STATE declared; assuming radios 0 and 1");
                                declared_radios.push((0, 1));
                                declared_radios.push((1, 1));
                            }

                            // TP-Link reports the WLANs it already holds (private
                            // 30) here; only TP-Link sends it.
                            if profile == vendor::profile::VendorProfile::TpLink {
                                let wtp_saved_wlans = elems
                                    .get(&MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
                                    .into_iter()
                                    .flatten()
                                    .filter_map(|e| match e {
                                        CwElem::Unknown(_, v) => vendor::vsp::split_value(v),
                                        _ => None,
                                    })
                                    .filter(|(vendor_id, _, _)| *vendor_id == vendor::tplink::VENDOR_ID)
                                    .find_map(|(_, _, tlvs)| {
                                        vendor::vsp::find(&tlvs, vendor::tplink::priv_id::WLAN_LIST)
                                            .and_then(vendor::tplink::parse_wlan_list)
                                    });
                                match &wtp_saved_wlans {
                                    Some(w) => info!(
                                        "[*] WTP {} holds {} saved WLAN(s): {}",
                                        peer,
                                        w.len(),
                                        w.iter().map(|s| format!("radio {}={}", s.radio_id, s.ssid)).collect::<Vec<_>>().join(", ")
                                    ),
                                    None => debug!("[*] WTP {} reported no saved WLAN list", peer),
                                }
                            }

                            let mac = ctx.mac.unwrap_or([0; 6]);
                            // On first contact with a WTP that carries no per-AP
                            // rows yet, seed them from the AC-wide global template
                            // so the Configure push reflects the global config;
                            // WTPs already carrying rows (materialized or legacy)
                            // are left as-is.
                            if radios.list_wlans(mac)?.is_empty() {
                                let caps = session_caps(&features, &devices, mac);
                                wcfg.materialize_with(&radios, mac, |g, _| g.applies_to(&caps))?;
                            }
                            // Build the WTP's WLAN list from the radio_wlans store,
                            // which `materialize` above seeded from the AC-wide
                            // global template (the initialization defaults live in
                            // the DB, so there is no hardcoded fallback here).
                            let wlans = configs_for_session(&radios, mac, &devices, &features, ac_ip, &dot1x)?;
                            if wlans.is_empty() {
                                warn!(
                                    "[!] {}: no WLAN configuration to push (all SSIDs skipped or out of scope)",
                                    device::mac_to_str(mac)
                                );
                            }
                            // Advanced radio features (fe28 OFDMA/MU-MIMO, fe31
                            // band navigation): configured in [h3c]; all-zero
                            // omits the element.
                            let fe28 = if h3c.ofdma != 0 || h3c.mumimo != 0 {
                                Some((h3c.ofdma, h3c.mumimo))
                            } else {
                                None
                            };
                            // fe31 (band navigation) rides when either the [h3c]
                            // setting or the global roaming policy asks for it.
                            let fe31 = if h3c.band_navigation != 0 {
                                Some(h3c.band_navigation)
                            } else if roaming_policy.get().band_steer {
                                Some(1)
                            } else {
                                None
                            };
                            // LED state is remembered per device: the web toggle
                            // stores it even when the AP is offline, so a WTP that
                            // reboots gets its saved state (typically "off") in
                            // this Configure-stage snapshot, before it enters Run.
                            let led = devices.get(mac)?.and_then(|d| d.led_on);
                            // Effective per-band radio settings (global template
                            // merged with the AP override) are carried by the
                            // H3C 0xfde8 band headers; H3C only.
                            let radio_headers = [
                                wcfg.effective_radio(mac, 1)?,
                                wcfg.effective_radio(mac, 2)?,
                            ];
                            let resp_msg = match profile {
                                // TP-Link WTPs accept only a narrow set of base
                                // element types here (2/3/12/16/23/32/37/40) and
                                // drop the whole message on anything else; the
                                // response carries no WLAN configuration. The
                                // form is built by vendor::tplink. The echo
                                // interval stays below miniac's 30s Run-state
                                // inbound deadline (see the builder's doc).
                                vendor::profile::VendorProfile::TpLink => {
                                    // The dms generation reads the private ids
                                    // with different meanings, so only the
                                    // records it shares with AC100 are sent;
                                    // see the builder.
                                    let model = devices
                                        .get(mac)?
                                        .and_then(|d| d.model)
                                        .unwrap_or_default();
                                    vendor::tplink::config_status_response(
                                        &vendor::tplink::ConfigStatusResp {
                                            seq,
                                            timers: (20, 20),
                                            ac_ip,
                                            ap_user: &[],
                                            band_steer: roaming_policy.get().band_steer,
                                            dms: vendor::tplink_dms::is_dms_generation(&model),
                                        },
                                    )
                                }
                                // RG-AP120-A requires only CAPWAP Timers (12) and
                                // WTP Fallback (40); it carries no WLAN config, so
                                // the WLANs go out in the Run-entry push below.
                                vendor::profile::VendorProfile::Ruijie => {
                                    vendor::ruijie::config_status_response(seq)
                                }
                                // AirEngine takes the RFC element set with its
                                // own 25 s Echo default; the WLANs are defined
                                // by the Run-entry WLAN Configuration Requests.
                                vendor::profile::VendorProfile::Huawei => {
                                    vendor::huawei::config_status_response(seq)
                                }
                                _ => vendor::h3c::config_status_response(
                                    &vendor::h3c::ConfigStatusResp {
                                        seq,
                                        ac_ip,
                                        peer,
                                        declared_radios: &declared_radios,
                                        wlans: &wlans,
                                        radios: radio_headers,
                                        fe28,
                                        fe31,
                                        led,
                                        roaming: Some(vendor::h3c::H3cRoaming::from_policy(
                                            &roaming_policy.get(),
                                            h3c.forbidden_join != 0,
                                        )),
                                    },
                                ),
                            };
                            let resp_buf = resp_msg.encode_for(frame(profile));
                            capdtls.write(&resp_buf).await?;
                            ctx.set_last_sent(&resp_msg, resp_buf);
                            cfg_status.mark_pushed([vendor::h3c::WLAN_CFG_H3C]);
                            // The TP-Link, Ruijie and Huawei forms carry no WLAN
                            // configuration, so their WLANs go out only in the
                            // later Run-entry push.
                            let resp_wlans = if matches!(
                                profile,
                                vendor::profile::VendorProfile::TpLink
                                    | vendor::profile::VendorProfile::Ruijie
                                    | vendor::profile::VendorProfile::Huawei
                            ) {
                                0
                            } else {
                                wlans.len()
                            };
                            logx::device(format!(
                                "pushed {} WLAN config(s) to {} in the config response",
                                resp_wlans,
                                peer
                            ));
                            info!(
                                "[>] to {}: config response with {} WLAN config(s) sent",
                                peer, resp_wlans
                            );

                            ctx.state = WtpState::DataCheck;
                            info!("[>] to {}: config resp sent, state -> DataCheck", peer);
                        }

                        (WtpState::DataCheck, MsgType::CHANGE_STATE_EV_REQ) => {
                            info!("[<] from {}: change state event req (seq {})", peer, seq);
                            if let Some(radio_states) = elems.get(&MsgElemType::RADIO_OP_STATE) {
                                for elem in radio_states {
                                    if let CwElem::RadioOp { radio_id, state } = elem {
                                        debug!("[*] radio {} state changed to {}", radio_id, state);
                                        // ctx.update_radio(*radio_id, *state);
                                    }
                                }
                            }
                            let mut resp_msg = CtrlMsg::new(MsgType::CHANGE_STATE_EV_RESP, seq);
                            let mut psk_provisioned = false;
                            if std::mem::take(&mut psk_provision_pending) {
                                match ctx.mac {
                                    Some(mac) => match devices.ensure_psk(mac) {
                                        Ok(psk) => match profile.psk_provision_element(&psk) {
                                            Some((tag, data)) => {
                                                resp_msg = resp_msg.add_elem(tag, &data);
                                                psk_provisioned = true;
                                            }
                                            None => warn!(
                                                "[!] with {}: profile has no PSK provisioning element",
                                                peer
                                            ),
                                        },
                                        Err(e) => warn!(
                                            "[!] WTP {}: PSK issue failed: {}",
                                            device::mac_to_str(mac),
                                            e
                                        ),
                                    },
                                    None => warn!(
                                        "[!] with {}: cannot issue PSK without WTP MAC",
                                        peer
                                    ),
                                }
                            }
                            let resp_buf = resp_msg.encode_for(frame(profile));
                            capdtls.write(&resp_buf).await?;
                            ctx.set_last_sent(&resp_msg, resp_buf);

                            ctx.state = WtpState::Run;
                            info!("[>] to {}: change state event resp sent, state -> Run", peer);
                            logx::device(format!("WTP {} entered Run state", peer));
                            // Persist the runtime FSM state and reachability for a
                            // MAC we know as of this peer.
                            if let Some(mac) = ctx.mac {
                                devices.set_state(mac, "Run")?;
                            }
                            // Proceeding to Run means the pushed configuration was
                            // accepted; drop the outstanding push so it is not
                            // retransmitted.
                            cfg_status.mark_acked(cfg_status.pending().collect::<Vec<u16>>());
                            ctx.last_sent = None;
                            if psk_provisioned {
                                psk_reset_due = Some(Instant::now() + PSK_RESET_DELAY);
                                psk_reset_attempts = 0;
                                // The PSK has been delivered: this address must
                                // not accept plaintext bootstrap traffic again.
                                bootstrap_peers.lock().await.remove(&peer.ip());
                                logx::device(format!(
                                    "PSK provisioned to {}; reset scheduled to switch to PSK DTLS",
                                    peer
                                ));
                            }

                            // TP-Link accepts WLAN configuration only in this
                            // private message and only while the WTP runs: its
                            // RFC Configuration Update Request parser drops the
                            // IEEE 802.11 Add WLAN element. One message carries
                            // one WLAN, so the set is pushed as a sequence. The
                            // message is not queued for retransmission - a
                            // vendor-form reply is not guaranteed, and a
                            // retransmit miss would tear the session down.
                            if profile == vendor::profile::VendorProfile::TpLink {
                                let mac = ctx.mac.unwrap_or([0; 6]);
                                // Seed per-AP rows from the AC-wide global template
                                // on first contact; the initialization defaults live
                                // in the DB, so there is no hardcoded fallback.
                                if radios.list_wlans(mac)?.is_empty() {
                                    let caps = session_caps(&features, &devices, mac);
                                    wcfg.materialize_with(&radios, mac, |g, _| {
                                        g.applies_to(&caps)
                                    })?;
                                }
                                let wlans = configs_for_session(&radios, mac, &devices, &features, ac_ip, &dot1x)?;
                                if wlans.is_empty() {
                                    warn!(
                                        "[!] {}: no WLAN configuration to push (all SSIDs skipped or out of scope)",
                                        device::mac_to_str(mac)
                                    );
                                }
                                // WLANs are re-applied on Run entry. Add WLAN
                                // (1024) overwrites its slot in place, so a
                                // modification needs no Del (1027) - which is never
                                // sent: on this WTP a delete clears the whole saved
                                // table. The push is not skipped when the WTP
                                // reports the same WLANs (private 30), because
                                // radio bring-up re-initializes the VAPs and the
                                // Adds must follow it.
                                //
                                // A radio starts admin-down and the WTP drops its
                                // WLAN config while down, so each radio is brought
                                // up first with a bare RADIO_ADMIN_STATE then the
                                // private radio record, one Configuration Update
                                // Request per reply (the WTP admits a single
                                // in-flight radio op). See `WtpContext::push_queue`.
                                for radio_id in 1..=2u8 {
                                    let hdr = wcfg.effective_radio(mac, radio_id)?;
                                    // A disabled radio stays administratively down:
                                    // only the bare state element goes out, with no
                                    // channel record that would bring it up.
                                    if !hdr.enable {
                                        let msg = vendor::tplink::radio_admin_state_request(
                                            ctx.next_seq(),
                                            radio_id,
                                            2,
                                        );
                                        ctx.push_msg(msg.encode_for(frame(profile)));
                                        continue;
                                    }
                                    let channel = vendor::tplink::channel_field(hdr.channel);
                                    for msg in [
                                        vendor::tplink::radio_admin_state_request(
                                            ctx.next_seq(),
                                            radio_id,
                                            2,
                                        ),
                                        vendor::tplink::radio_config_request(
                                            ctx.next_seq(),
                                            radio_id,
                                            channel,
                                            hdr.power,
                                            hdr.mode,
                                            hdr.bandwidth,
                                        ),
                                    ] {
                                        ctx.push_msg(msg.encode_for(frame(profile)));
                                    }
                                }
                                // The dms generation (TL-7AP…) keeps the private
                                // WLAN update message but parses a 19-byte Add
                                // WLAN prefix and carries 802.1X in the vendor
                                // security option; the AC100 generation uses
                                // the 17-byte prefix and has no enterprise block.
                                let model = devices
                                    .get(mac)?
                                    .and_then(|d| d.model)
                                    .unwrap_or_default();
                                let dms = vendor::tplink_dms::is_dms_generation(&model);
                                for w in &wlans {
                                    let req = if dms {
                                        match vendor::tplink_dms::wlan_config_update_request(
                                            ctx.next_seq(),
                                            w,
                                        ) {
                                            Some(req) => req,
                                            None => {
                                                warn!(
                                                    "[!] {}: SSID '{}' not pushed; its security \
                                                     policy cannot be encoded for this generation",
                                                    peer,
                                                    String::from_utf8_lossy(&w.ssid)
                                                );
                                                continue;
                                            }
                                        }
                                    } else {
                                        vendor::tplink::wlan_config_update_request(
                                            ctx.next_seq(),
                                            w,
                                        )
                                    };
                                    ctx.burst_msg(req.encode_for(frame(profile)));
                                }
                                // Smart-roam (11k/11v/11r + RSSI/rate kick) is a
                                // mtype 7 follow-up. The two generations carry it
                                // differently: 7AP uses vendor payload type 0x57,
                                // AP1300GI uses top-level element 87. The 7AP
                                // parser expands the same 36-byte payload into its
                                // 0x128 steer model.
                                if model.is_empty() {
                                    warn!(
                                        "[!] {}: model unknown; falling back to element 87 for smart-roam",
                                        peer
                                    );
                                }
                                // Pushed on every configuration snapshot rather
                                // than only on policy changes: an AP reboot
                                // restores its own smart-roam defaults.
                                let roam =
                                    vendor::tplink::SmartRoam::from_policy(&roaming_policy.get());
                                let req = if vendor::tplink_dms::is_dms_generation(&model) {
                                    vendor::tplink::smart_roam_vendor_payload_request(
                                        ctx.next_seq(),
                                        &roam,
                                    )
                                } else {
                                    vendor::tplink::smart_roam_element_87_request(
                                        ctx.next_seq(),
                                        &roam,
                                    )
                                };
                                ctx.burst_msg(req.encode_for(frame(profile)));
                                // Re-apply the remembered LED setting: an AP
                                // restart resets its LED, so the last state the
                                // operator chose (or the WTP reported) is pushed
                                // again. Unknown (never reported) pushes nothing.
                                if let Some(on) = devices.get(mac)?.and_then(|d| d.led_on) {
                                    if let Some(req) = profile.led_update_request(ctx.next_seq(), on) {
                                        ctx.burst_msg(req.encode_for(frame(profile)));
                                    }
                                }
                                let radios_queued = ctx.push_queue.len();
                                let burst_queued = ctx.push_burst.len();
                                for buf in ctx.release_push() {
                                    capdtls.write(&buf).await?;
                                }
                                info!(
                                    "[>] to {}: {} radio bring-up message(s) serialized, {} WLAN message(s) queued",
                                    peer, radios_queued, burst_queued
                                );
                                logx::device(format!(
                                    "pushed {} WLAN config(s) to {} in Run state",
                                    wlans.len(),
                                    peer
                                ));
                            }
                            // RG-AP120-A takes WLANs in the private 0x33DD01
                            // message, one Add WLAN element (1024) per message;
                            // the WTP acknowledges each with 0x33DD02. As with
                            // TP-Link, the set is released after the change-state
                            // response and is not retransmitted.
                            //
                            // Radio bring-up: each radio is brought up with a
                            // bare Radio Admin State (element 31) followed by a
                            // Configure Update Request carrying channel (1028),
                            // TX power (1041) and WTP Radio Config (1046). The
                            // config-done VSP (0x1010) is sent after all WLANs
                            // so the WTP applies the accumulated configuration.
                            if profile == vendor::profile::VendorProfile::Ruijie {
                                let mac = ctx.mac.unwrap_or([0; 6]);
                                if radios.list_wlans(mac)?.is_empty() {
                                    let caps = session_caps(&features, &devices, mac);
                                    wcfg.materialize_with(&radios, mac, |g, _| {
                                        g.applies_to(&caps)
                                    })?;
                                }
                                if radios.list_wlans(mac)?.is_empty() {
                                    warn!(
                                        "[!] {}: no WLAN configuration to push (all SSIDs skipped or out of scope)",
                                        device::mac_to_str(mac)
                                    );
                                }
                                // RGOS has no "delete WLAN" primitive over CAPWAP
                                // (apagd 0x417060 registers only 23 and 0x33DD01,
                                // and the Add WLAN decoder 0x41e704 has no 0x401
                                // branch), so a disabled WLAN is simply not
                                // pushed. Its row stays in the DB for the
                                // management view and reappears when re-enabled.
                                let wlans = configs_for_session(&radios, mac, &devices, &features, ac_ip, &dot1x)?;
                                for radio_id in 1..=2u8 {
                                    let hdr = wcfg.effective_radio(mac, radio_id)?;
                                    if !hdr.enable {
                                        let msg = vendor::ruijie::radio_admin_state_request(
                                            ctx.next_seq(),
                                            radio_id,
                                            1,
                                        );
                                        ctx.push_msg(msg.encode_for(frame(profile)));
                                        continue;
                                    }
                                    let channel = hdr.channel as u8;
                                    let msg = vendor::ruijie::radio_admin_state_request(
                                        ctx.next_seq(),
                                        radio_id,
                                        2,
                                    );
                                    ctx.push_msg(msg.encode_for(frame(profile)));
                                    let msg = vendor::ruijie::radio_config_request(
                                        ctx.next_seq(),
                                        radio_id,
                                        channel,
                                        hdr.power as u8,
                                        hdr.mode,
                                    );
                                    ctx.push_msg(msg.encode_for(frame(profile)));
                                    // Channel width rides in the 11n VSP; it also
                                    // restores the AP's factory A-MPDU / short GI
                                    // / LDPC defaults, which the same blob writes.
                                    if let Some(msg) = vendor::ruijie::ht_11n_request(
                                        ctx.next_seq(),
                                        radio_id,
                                        hdr.bandwidth,
                                    ) {
                                        ctx.push_msg(msg.encode_for(frame(profile)));
                                    }
                                }
                                for w in &wlans {
                                    // The VLAN mapping must be installed before
                                    // the Add WLAN that references it.
                                    if let Some(req) = vendor::ruijie::vlan_mapping_request(
                                        ctx.next_seq(),
                                        w.wlan_id,
                                        w.vlan_id,
                                    ) {
                                        ctx.burst_msg(req.encode_for(frame(profile)));
                                    }
                                    let req = vendor::ruijie::wlan_config_update_request(
                                        ctx.next_seq(),
                                        w,
                                    );
                                    ctx.burst_msg(req.encode_for(frame(profile)));
                                }
                                let done = vendor::ruijie::config_done_request(ctx.next_seq());
                                ctx.burst_msg(done.encode_for(frame(profile)));
                                // Re-apply the remembered LED setting: an AP
                                // restart resets its LED, so the last state the
                                // operator chose is pushed again. RGOS does not
                                // report the LED state back, so there is nothing
                                // to learn from Echo.
                                if let Some(on) = devices.get(mac)?.and_then(|d| d.led_on) {
                                    if let Some(req) = profile.led_update_request(ctx.next_seq(), on) {
                                        ctx.burst_msg(req.encode_for(frame(profile)));
                                    }
                                }
                                let radios_queued = ctx.push_queue.len();
                                let burst_queued = ctx.push_burst.len();
                                for buf in ctx.release_push() {
                                    capdtls.write(&buf).await?;
                                }
                                info!(
                                    "[>] to {}: {} radio message(s), {} WLAN/config-done message(s) queued for Ruijie",
                                    peer, radios_queued, burst_queued
                                );
                                logx::device(format!(
                                    "pushed {} radio(s) and {} WLAN config(s) to {} in Run state",
                                    radios_queued,
                                    wlans.len(),
                                    peer
                                ));
                            }
                            // AirEngine takes each WLAN as a standard IEEE 802.11
                            // WLAN Configuration Request (3398913): one Add WLAN
                            // (1024) plus its RSN IE (1029) per message. Enterprise
                            // WLANs first queue a private configuration request (0x0007DB81)
                            // with the VAP/SSID/security profiles and RADIUS server
                            // group. Per-VAP roaming switches (11k/11v/11r/band steer)
                            // and per-radio smart-roam/load-balance settings follow as
                            // WCTRL TLVs in element 37. Messages are released one at a
                            // time on the matching response or the serialized-push timeout.
                            if profile == vendor::profile::VendorProfile::Huawei {
                                let mac = ctx.mac.unwrap_or([0; 6]);
                                if radios.list_wlans(mac)?.is_empty() {
                                    let caps = session_caps(&features, &devices, mac);
                                    wcfg.materialize_with(&radios, mac, |g, _| {
                                        g.applies_to(&caps)
                                    })?;
                                }
                                let wlans = configs_for_session(
                                    &radios, mac, &devices, &features, ac_ip, &dot1x,
                                )?;
                                if wlans.is_empty() {
                                    warn!(
                                        "[!] {}: no WLAN configuration to push (all SSIDs skipped or out of scope)",
                                        device::mac_to_str(mac)
                                    );
                                }
                                let policy = roaming_policy.get();
                                let mut radio_ids: Vec<u8> =
                                    radios.list_by_device(mac)?.into_iter().map(|r| r.radio_id).collect();
                                let mut pushed_wlans = 0usize;
                                let mut desired_profiles: Vec<(u8, u8)> = Vec::new();
                                for w in &wlans {
                                    if !(1..=16).contains(&w.wlan_id) {
                                        warn!(
                                            "[!] to {}: WLAN slot {}/{} skipped: outside 1..=16",
                                            peer, w.radio_id, w.wlan_id
                                        );
                                        continue;
                                    }
                                    // An enterprise WLAN needs the AP's local
                                    // WLAN profiles and RADIUS endpoint before
                                    // the standard Add WLAN binds it.
                                    if w.security.akm.is_enterprise() {
                                        if let Some(radius) = &w.security.radius {
                                            let auth_ip = match vendor::huawei::resolve_radius_ipv4(
                                                &radius.auth_server,
                                                radius.auth_port,
                                            )
                                            .await
                                            {
                                                Ok(ip) => ip,
                                                Err(e) => {
                                                    warn!(
                                                        "[!] to {}: Huawei enterprise WLAN {}/{} skipped: {e}",
                                                        peer, w.radio_id, w.wlan_id
                                                    );
                                                    continue;
                                                }
                                            };
                                            match vendor::huawei::enterprise_wlan_records(
                                                w, radius, auth_ip,
                                            ) {
                                                Ok(records) => {
                                                    let req = vendor::huawei::private_config_request(
                                                        ctx.next_seq(),
                                                        &records,
                                                    );
                                                    ctx.push_msg(req.encode_for(frame(profile)));
                                                    desired_profiles.push((w.radio_id, w.wlan_id));
                                                }
                                                Err(e) => {
                                                    warn!(
                                                        "[!] to {}: Huawei enterprise WLAN {}/{} skipped: {e}",
                                                        peer, w.radio_id, w.wlan_id
                                                    );
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                    let req = vendor::huawei::wlan_config_update_request(
                                        ctx.next_seq(),
                                        w,
                                    );
                                    ctx.push_msg(req.encode_for(frame(profile)));
                                    let roaming = vendor::huawei::wctrl_roaming_vap_request(
                                        ctx.next_seq(),
                                        w.radio_id,
                                        w.wlan_id,
                                        &policy,
                                    );
                                    ctx.push_msg(roaming.encode_for(frame(profile)));
                                    pushed_wlans += 1;
                                    if !radio_ids.contains(&w.radio_id) {
                                        radio_ids.push(w.radio_id);
                                    }
                                }
                                match devices.huawei_profile_slots(mac) {
                                    Ok(previous) => {
                                        let mut deletes = Vec::new();
                                        for (radio_id, wlan_id) in previous {
                                            if !desired_profiles
                                                .contains(&(radio_id, wlan_id))
                                            {
                                                deletes.extend(
                                                    vendor::huawei::delete_wlan_profiles(
                                                        radio_id, wlan_id,
                                                    ),
                                                );
                                            }
                                        }
                                        if !deletes.is_empty() {
                                            let req = vendor::huawei::private_config_request(
                                                ctx.next_seq(),
                                                &deletes,
                                            );
                                            ctx.push_msg(req.encode_for(frame(profile)));
                                        }
                                        if let Err(e) = devices
                                            .replace_huawei_profile_slots(mac, &desired_profiles)
                                        {
                                            warn!(
                                                "[!] to {}: cannot persist Huawei profile slots: {e}",
                                                peer
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        warn!(
                                            "[!] to {}: cannot load Huawei profile slots: {e}",
                                            peer
                                        );
                                    }
                                }
                                radio_ids.sort_unstable();
                                radio_ids.dedup();
                                for radio_id in radio_ids {
                                    let roaming = vendor::huawei::wctrl_roaming_radio_request(
                                        ctx.next_seq(),
                                        radio_id,
                                        &policy,
                                    );
                                    ctx.push_msg(roaming.encode_for(frame(profile)));
                                }
                                let queued = ctx.push_queue.len();
                                for buf in ctx.release_push() {
                                    capdtls.write(&buf).await?;
                                }
                                info!(
                                    "[>] to {}: {} configuration message(s) queued for AirEngine",
                                    peer, queued
                                );
                                logx::device(format!(
                                    "pushed {} WLAN config(s) to {} in Run state",
                                    pushed_wlans,
                                    peer
                                ));
                            }
                        }

                        (WtpState::Run | WtpState::ImageData, MsgType::ECHO_REQ) => {
                            debug!("[<] from {}: echo req (seq {})", peer, seq);
                            // TP-Link repeats its private records in every Echo
                            // Request, including private 56 (LED status): the
                            // WTP's current LED state is authoritative, so a
                            // change (operator push or autonomous) is recorded
                            // and persisted for the management plane.
                            if profile == vendor::profile::VendorProfile::TpLink {
                                let reported = elems
                                    .get(&MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
                                    .and_then(|items| {
                                        items.iter().find_map(|item| match item {
                                            CwElem::Unknown(_, v) => {
                                                vendor::tplink::parse_led_status(v)
                                            }
                                            _ => None,
                                        })
                                    });
                                if let Some(on) = reported {
                                    if ctx.led_on != Some(on) {
                                        ctx.led_on = Some(on);
                                        if let Some(mac) = ctx.mac {
                                            match devices.set_led_on(mac, on) {
                                                Ok(()) => logx::device(format!(
                                                    "WTP {} LED is {}",
                                                    device::mac_to_str(mac),
                                                    if on { "on" } else { "off" }
                                                )),
                                                Err(e) => {
                                                    warn!("[!] LED state persist failed: {}", e)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            let resp_msg = CtrlMsg::new(MsgType::ECHO_RESP, seq);
                            let resp_buf = resp_msg.encode_for(frame(profile));
                            capdtls.write(&resp_buf).await?;
                            ctx.set_last_sent(&resp_msg, resp_buf);
                            debug!("[>] to {}: echo resp", peer);
                        }
                        (WtpState::Run | WtpState::ImageData, MsgType::ECHO_RESP) => {
                            debug!("[<] from {}: echo resp (seq {})", peer, seq);
                        }

                        (WtpState::Run, t)
                            if profile == vendor::profile::VendorProfile::Huawei
                                && t == vendor::huawei::HUAWEI_PRIVATE_CONFIG_RESP =>
                        {
                            // Huawei private configuration response
                            // (0x0007DB82): releases the next serialized push.
                            info!(
                                "[<] from {}: private configuration resp (seq {})",
                                peer, seq
                            );
                            for buf in ctx.release_push() {
                                capdtls.write(&buf).await?;
                            }
                        }

                        (WtpState::Run, t)
                            if t == MsgType::WLAN_CONFIG_UPDATE_RESP =>
                        {
                            // Reply to the IEEE 802.11 WLAN Configuration Request
                            // (3398913), which TP-Link, Ruijie and Huawei all use.
                            // It echoes the arguments the WTP accepted; the push
                            // itself is not queued, so this only records that the
                            // WTP answered and releases the next serialized WLAN.
                            info!("[<] from {}: WLAN configuration update resp (seq {})", peer, seq);
                            // Release the next serialized push, if any is due.
                            for buf in ctx.release_push() {
                                debug!("[>] to {}: next serialized push sent", peer);
                                capdtls.write(&buf).await?;
                            }
                        }

                        (_, t) if t == vendor::h3c::WTP_CHAN_UTIL_REQ => {
                            // AX60 channel-utilization report (element 0xfe20,
                            // [2G%, 5G%]); ack with mtype 146 + zero Result Code
                            // so the WTP drops its pending copy instead of
                            // retransmitting every 10s. The AX60 also reports
                            // while it is in Configure or Image Data state.
                            debug!("[<] from {}: chan util report (seq {})", peer, seq);
                            let resp_msg = CtrlMsg::new(vendor::h3c::WTP_CHAN_UTIL_RESP, seq)
                                .with_result_success();
                            let resp_buf = resp_msg.encode_for(frame(profile));
                            capdtls.write(&resp_buf).await?;
                            ctx.set_last_sent(&resp_msg, resp_buf);
                            debug!("[>] to {}: chan util ack", peer);
                        }

                        (WtpState::Run, MsgType::WTP_EVENT_REQ) => {
                            info!("[<] from {}: wtp event (seq {})", peer, seq);
                            // Log radio/station event elements for observability.
                            for (tag, items) in &elems {
                                let label = match *tag {
                                    MsgElemType::DECRYPT_ERR_REPORT => "decrypt-err",
                                    MsgElemType::DUPLICATE_IPV4_ADDR => "dup-ipv4",
                                    MsgElemType::DUPLICATE_IPV6_ADDR => "dup-ipv6",
                                    MsgElemType::WTP_RADIO_STATS => "radio-stats",
                                    MsgElemType::WTP_REBOOT_STATS => "reboot-stats",
                                    MsgElemType::DEL_STATION => "del-station",
                                    MsgElemType::VENDOR_SPECIFIC_PAYLOAD => "vendor",
                                    _ => "other",
                                };
                                for item in items {
                                    debug!("[*] wtp event element {}: {:?}", label, item);
                                }
                            }
                            // TP-Link reports two things here: the per-radio station
                            // report (top-level element 51) and, every ~20 s, the
                            // per-radio resource info (private 37). Both are
                            // TP-Link-only (RFC id 51 is Transport Protocol).
                            if profile == vendor::profile::VendorProfile::TpLink {
                                let wmac = ctx.mac.unwrap_or([0; 6]);
                                // Each report is the radio's complete associated
                                // set: it refreshes the listed stations and drops
                                // the rest.
                                if let Some(items) = elems.get(&vendor::tplink::STATION_REPORT_TAG) {
                                    for item in items {
                                        if let CwElem::Unknown(_, v) = item {
                                            match vendor::tplink::parse_station_report(v) {
                                                Some(rep) => {
                                                    match apply_station_report(&stations, wmac, &rep) {
                                                        Ok(n) if n > 0 => logx::station(format!(
                                                            "station report on {}: radio {} has {} station(s) ({} changed)",
                                                            device::mac_to_str(wmac),
                                                            rep.radio_id,
                                                            rep.stations.len(),
                                                            n
                                                        )),
                                                        Ok(_) => debug!(
                                                            "[*] station report: radio {} has {} station(s), unchanged",
                                                            rep.radio_id,
                                                            rep.stations.len()
                                                        ),
                                                        Err(e) => warn!("[!] station report persist failed: {}", e),
                                                    }
                                                }
                                                None => debug!(
                                                    "[*] station report: malformed value ({}B)",
                                                    v.len()
                                                ),
                                            }
                                        }
                                    }
                                }
                                // Private 37 records the radio's live band, channel
                                // and TX power, so the web view shows the RF state
                                // actually in use.
                                if let Some(items) = elems.get(&MsgElemType::VENDOR_SPECIFIC_PAYLOAD) {
                                    for item in items {
                                        if let CwElem::Unknown(_, v) = item {
                                            let Some((vendor_id, _, tlvs)) = vendor::vsp::split_value(v) else {
                                                continue;
                                            };
                                            if vendor_id != vendor::tplink::VENDOR_ID {
                                                continue;
                                            }
                                            let Some(ri) = vendor::vsp::find(&tlvs, vendor::tplink::priv_id::AP_RES_INFO)
                                                .and_then(vendor::tplink::parse_ap_res_info)
                                            else {
                                                continue;
                                            };
                                            if let Err(e) = radios.set_rf(wmac, ri.radio_id, ri.band, ri.channel, ri.tx_power) {
                                                warn!("[!] radio RF persist failed: {}", e);
                                            }
                                        }
                                    }
                                }
                                // This traffic also proves the WTP is alive;
                                // `last_seen` stays in memory and only reaches
                                // the DB when the AC exits normally.
                                if let Some(mac) = ctx.mac {
                                    devices.mark_live(mac);
                                }
                            }
                            // RGOS reports each radio's average client RSSI as
                            // bare element 0xa6 (`count, (radio, rssi i8) *
                            // count`). There is no matching field in the radio
                            // model, so it is decoded for observability; an
                            // unchanged value repeats every report.
                            if profile == vendor::profile::VendorProfile::Ruijie {
                                let report = elems
                                    .get(&vendor::ruijie::AVG_RSSI_VSP)
                                    .and_then(|items| {
                                        items.iter().find_map(|item| match item {
                                            CwElem::Unknown(_, v) => Some(v.as_slice()),
                                            _ => None,
                                        })
                                    });
                                if let Some(value) = report {
                                    let rssi = vendor::ruijie::parse_avg_rssi(value);
                                    if rssi.is_empty() {
                                        debug!(
                                            "[*] avg rssi report: malformed value ({}B)",
                                            value.len()
                                        );
                                    } else {
                                        debug!("[*] avg rssi report: {:?}", rssi);
                                    }
                                }
                                if let Some(mac) = ctx.mac {
                                    devices.mark_live(mac);
                                }
                            }
                            // Periodic event reports carry no auditable state
                            // change (station changes are logged above only when
                            // they alter the set), so they are not written to
                            // the management log ring.
                            let resp_msg = CtrlMsg::new(MsgType::WTP_EVENT_RESP, seq);
                            let resp_buf = resp_msg.encode_for(frame(profile));
                            capdtls.write(&resp_buf).await?;
                            ctx.set_last_sent(&resp_msg, resp_buf);
                            info!("[>] to {}: wtp event resp", peer);
                        }

                        (WtpState::Run, MsgType::STATION_CONFIG_REQ) => {
                            info!("[<] from {}: station config (seq {})", peer, seq);
                            if let Some(adds) = elems.get(&MsgElemType::ADD_STATION) {
                                // Resolve each station's band/SSID by matching
                                // the WLAN it joined against the per-radio
                                // configuration pushed for this WTP.
                                let wlans = radios.list_wlans(ctx.mac.unwrap_or([0; 6])).unwrap_or_default();
                                for a in adds {
                                    if let CwElem::Unknown(_, v) = a {
                                        if v.len() >= 7 {
                                            let mut mac = [0u8; 6];
                                            mac.copy_from_slice(&v[..6]);
                                            let wlan_id = v[6];
                                            let mut radio_id = 0u8;
                                            let mut ssid = None;
                                            if let Some(rw) = wlans.iter().find(|w| w.wlan_id == wlan_id) {
                                                radio_id = rw.radio_id;
                                                ssid = Some(rw.ssid.clone());
                                            }
                                            let st = stations.upsert(
                                                ctx.mac.unwrap_or([0; 6]),
                                                mac,
                                                radio_id,
                                                wlan_id,
                                                "associated",
                                                None,
                                                ssid.as_deref(),
                                                None,
                                            );
                                            match st {
                                                Ok(_) => {
                                                    ctx.add_station(capwap::RuntimeStation {
                                                        mac,
                                                        radio_id,
                                                        wlan_id,
                                                        ssid,
                                                        rssi: None,
                                                        ip: None,
                                                        state: "associated".into(),
                                                    });
                                                    logx::station(format!(
                                                        "station {} added on {} (radio {}, wlan {})",
                                                        device::mac_to_str(mac), peer, radio_id, wlan_id,
                                                    ));
                                                }
                                                Err(e) => warn!("[!] station persist failed: {}", e),
                                            }
                                        } else {
                                            debug!("[*] add-station: short payload ({})", v.len());
                                        }
                                    }
                                }
                            }
                            if let Some(dels) = elems.get(&MsgElemType::DEL_STATION) {
                                for d in dels {
                                    if let CwElem::Unknown(_, v) = d {
                                        if v.len() >= 6 {
                                            let mut mac = [0u8; 6];
                                            mac.copy_from_slice(&v[..6]);
                                            if let Err(e) = stations.delete(ctx.mac.unwrap_or([0; 6]), mac) {
                                                warn!("[!] station delete failed: {}", e);
                                            }
                                            ctx.remove_station(mac);
                                            logx::station(format!("station {} removed from {}", device::mac_to_str(mac), peer));
                                        }
                                    }
                                }
                            }
                            let resp_msg = CtrlMsg::new(MsgType::STATION_CONFIG_RESP, seq)
                                .with_result_success();
                            let resp_buf = resp_msg.encode_for(frame(profile));
                            capdtls.write(&resp_buf).await?;
                            ctx.set_last_sent(&resp_msg, resp_buf);
                            info!("[>] to {}: station config resp", peer);
                        }

                        (_, MsgType::CONFIG_UPDATE_RESP) => {
                            info!("[<] from {}: config update resp (seq {})", peer, seq);
                            if profile == vendor::profile::VendorProfile::Huawei
                                && fw_upgrade.state == firmware::UpgradeState::Announced
                            {
                                let code = vendor::huawei::result_code_be(&msg).unwrap_or(0xff);
                                info!(
                                    "[<] from {}: Huawei update decision result {}",
                                    peer, code
                                );
                                match code {
                                    1 => {
                                        logx::firmware(format!(
                                            "Huawei WTP {} accepted update request; awaiting image data request",
                                            device::mac_to_str(ctx.mac.unwrap_or([0; 6]))
                                        ));
                                    }
                                    0 if huawei_fw
                                        .as_ref()
                                        .is_some_and(|h| h.kind == firmware::FirmwareKind::Full) =>
                                    {
                                        // The AP already holds the announced image as
                                        // next startup: reset it into the new image.
                                        let name = fw_upgrade
                                            .image_id
                                            .as_ref()
                                            .map(|id| id.name.clone())
                                            .unwrap_or_else(|| RESET_IMAGE_NAME.to_vec());
                                        fw_upgrade.abort();
                                        if let Some(id) = fw_record_id.take() {
                                            let _ = fw.mark_done(id);
                                        }
                                        if ctx.state == WtpState::Run {
                                            let reset =
                                                vendor::huawei::reset_request(ctx.next_seq(), &name);
                                            let buf = reset.encode_for(frame(profile));
                                            capdtls.write(&buf).await?;
                                            ctx.set_last_sent(&reset, buf);
                                            fw_upgrade.reset_sent();
                                            logx::firmware(format!(
                                                "Huawei WTP {} already holds the image; reset requested",
                                                device::mac_to_str(ctx.mac.unwrap_or([0; 6]))
                                            ));
                                        } else {
                                            // Join-time path: the AP resets itself when
                                            // the image is already the next startup one.
                                            fw_upgrade.finish();
                                            logx::firmware(format!(
                                                "Huawei WTP {} already holds the image; AP will restart itself",
                                                device::mac_to_str(ctx.mac.unwrap_or([0; 6]))
                                            ));
                                        }
                                    }
                                    2 => {
                                        logx::firmware(format!(
                                            "Huawei WTP {} already runs the announced version",
                                            device::mac_to_str(ctx.mac.unwrap_or([0; 6]))
                                        ));
                                        fw_upgrade.abort();
                                    }
                                    other => {
                                        warn!(
                                            "[!] from {}: Huawei update request rejected (result {})",
                                            peer, other
                                        );
                                        fw_upgrade.abort();
                                    }
                                }
                                if ctx.last_sent.as_ref().map(|l| l.msg_type)
                                    == Some(MsgType::CONFIG_UPDATE_REQ)
                                {
                                    ctx.last_sent = None;
                                }
                                for buf in ctx.release_push() {
                                    capdtls.write(&buf).await?;
                                }
                                continue;
                            }
                            // H3C WTPs answer with tag 33 (Result Code) as a 4-byte
                            // big-endian value (AX60 CWAssembleConfigurationUpdateResponse
                            // 0x3029c); 0 means applied, non-zero rejects the update.
                            // In Run state the same response also carries the
                            // RFC 5415 §9.1 image-announcement result.
                            match vendor::h3c::ConfigUpdateResp::decode(&msg) {
                                Ok(resp)
                                    if fw_upgrade.state == firmware::UpgradeState::Announced =>
                                {
                                    // RFC 5415 §9.1: the WTP answers the image
                                    // announcement with result 0 (start download),
                                    // 17 "Image Already Present" (reset into it) or
                                    // another non-zero rejection (abort).
                                    if resp.is_success() {
                                        info!(
                                            "[>] to {}: image announced; awaiting Initiate Download",
                                            peer
                                        );
                                    } else {
                                        let name = match fw_upgrade.image_id.as_ref() {
                                            Some(id) => id.name.clone(),
                                            None => RESET_IMAGE_NAME.to_vec(),
                                        };
                                        fw_upgrade.abort();
                                        if resp.result_code == 17 {
                                            logx::firmware(format!(
                                                "WTP {} already holds the announced image; reset requested",
                                                peer
                                            ));
                                            if let Some(id) = fw_record_id.take() {
                                                if let Err(e) = fw.mark_done(id) {
                                                    warn!("[!] firmware mark_done failed: {}", e);
                                                }
                                            }
                                            let reset = profile.reset_request(ctx.next_seq(), &name);
                                            let buf = reset.encode_for(frame(profile));
                                            capdtls.write(&buf).await?;
                                            ctx.set_last_sent(&reset, buf);
                                            fw_upgrade.reset_sent();
                                        } else {
                                            warn!(
                                                "[!] from {}: image announcement rejected (result {})",
                                                peer, resp.result_code
                                            );
                                            logx::firmware(format!(
                                                "firmware download to {} refused by the WTP (result {})",
                                                peer, resp.result_code
                                            ));
                                        }
                                    }
                                }
                                Ok(resp) if resp.is_success() => {
                                    cfg_status.mark_acked(cfg_status.pending().collect::<Vec<u16>>());
                                    // Acknowledged: this WTP's materialized config is
                                    // now in sync, so it leaves the pending-sync set.
                                    if let Some(mac) = ctx.mac {
                                        if let Err(e) = wcfg.clear_pending(mac) {
                                            warn!("[!] clear pending for {} failed: {}", peer, e);
                                        }
                                    }
                                    logx::device(format!("WTP {} acknowledged configuration update", peer));
                                }
                                Ok(resp) => {
                                    warn!("[!] from {}: config update rejected (result {})", peer, resp.result_code);
                                    logx::device(format!(
                                        "WTP {} rejected configuration update (result {})",
                                        peer, resp.result_code
                                    ));
                                }
                                Err(e) => warn!("[!] from {}: malformed config update resp: {}", peer, e),
                            }
                            // Clear the outstanding request only if it was our Config
                            // Update Request, so an unrelated response cannot drop a
                            // pending retransmission.
                            if ctx.last_sent.as_ref().map(|l| l.msg_type) == Some(MsgType::CONFIG_UPDATE_REQ) {
                                ctx.last_sent = None;
                            }
                            // Release the next serialized radio bring-up message.
                            for buf in ctx.release_push() {
                                debug!("[>] to {}: next serialized push sent", peer);
                                capdtls.write(&buf).await?;
                            }
                        }

                        // RFC 5415 9.1, Image Data state: a WTP that joined
                        // without the expected image asks for a download before
                        // configuration. The AC enters Image Data, advertises the
                        // image (size, MD5) and streams the blocks; the WTP resets
                        // itself once the transfer completes.
                        (WtpState::Join | WtpState::Configure | WtpState::ImageData, MsgType::IMAGE_DATA_REQ) => {
                            info!("[<] from {}: image data req (seq {})", peer, seq);
                            if profile == vendor::profile::VendorProfile::Huawei {
                                handle_huawei_image_data_req(
                                    &mut capdtls,
                                    &mut ctx,
                                    &mut fw_upgrade,
                                    &mut huawei_fw,
                                    &mut huawei_piece_index,
                                    &mut fw_record_id,
                                    &fw,
                                    profile,
                                    peer,
                                    seq,
                                    &msg,
                                )
                                .await?;
                                continue;
                            }
                            let wants = elems.contains_key(&MsgElemType::INIT_DOWNLOAD)
                                || elems.contains_key(&MsgElemType::IMAGE_ID);
                            if !wants {
                                debug!("[<] from {}: image data req carries no download request", peer);
                                continue;
                            }
                            if fw_upgrade.session.is_none() {
                                let (img, bytes, id) = match requested_image(&fw, &devices, ctx.mac, &elems, profile) {
                                    Some((img, id)) => match fw.load_image_bytes(img.id) {
                                        Ok(Some(bytes)) => (img, bytes, id),
                                        Ok(None) => {
                                            warn!("[!] image {} missing from disk", img.stored_path);
                                            continue;
                                        }
                                        Err(e) => {
                                            warn!("[!] cannot read image {}: {}", img.stored_path, e);
                                            continue;
                                        }
                                    },
                                    None => {
                                        warn!("[!] from {}: no catalogued image for the requested identifier", peer);
                                        let resp = image_data_response(seq, 1, None);
                                        let buf = resp.encode_for(frame(profile));
                                        capdtls.write(&buf).await?;
                                        ctx.set_last_sent(&resp, buf);
                                        continue;
                                    }
                                };
                                let mac = ctx.mac.unwrap_or([0; 6]);
                                match fw.record_start(&mac, &img.stored_path, img.size as u32, &img.hash) {
                                    Ok(rid) => fw_record_id = Some(rid),
                                    Err(e) => warn!("[!] firmware record start failed: {}", e),
                                }
                                logx::firmware(format!(
                                    "firmware {} download started for {} (Image Data state)",
                                    img.stored_path,
                                    device::mac_to_str(mac)
                                ));
                                fw_upgrade.begin(bytes, IMAGE_BLOCK_SIZE, id);
                            }
                            // The image may already be loaded and announced (the
                            // Join Response carried its identifier): start the
                            // transfer without re-reading the catalogue.
                            if fw_upgrade.state == firmware::UpgradeState::Announced {
                                fw_upgrade.start_download();
                            }
                            if fw_upgrade.session.is_some() && ctx.state != WtpState::ImageData {
                                // The WTP asked for the image before configuration,
                                // so it is in Image Data state; mirror it here so
                                // its Image Data Responses advance the transfer.
                                ctx.state = WtpState::ImageData;
                                info!("[>] to {}: state -> ImageData", peer);
                            }
                            start_image_transfer(
                                &mut capdtls,
                                &mut ctx,
                                &mut fw_upgrade,
                                profile,
                                peer,
                                seq,
                            )
                            .await?;
                        }

                        // RFC 5415 9.1, Run state: the WTP was told the image in
                        // a Configuration Update Request and answers with its own
                        // Image Data Request / Initiate Download. The transfer
                        // then runs in the Run state and the WTP resets only when
                        // the AC sends a Reset Request.
                        (WtpState::Run, MsgType::IMAGE_DATA_REQ) => {
                            info!("[<] from {}: image data req (seq {})", peer, seq);
                            if profile == vendor::profile::VendorProfile::Huawei {
                                handle_huawei_image_data_req(
                                    &mut capdtls,
                                    &mut ctx,
                                    &mut fw_upgrade,
                                    &mut huawei_fw,
                                    &mut huawei_piece_index,
                                    &mut fw_record_id,
                                    &fw,
                                    profile,
                                    peer,
                                    seq,
                                    &msg,
                                )
                                .await?;
                                continue;
                            }
                            let wants = elems.contains_key(&MsgElemType::INIT_DOWNLOAD)
                                || elems.contains_key(&MsgElemType::IMAGE_ID);
                            if !wants {
                                debug!("[<] from {}: image data req carries no download request", peer);
                                continue;
                            }
                            if fw_upgrade.session.is_none() {
                                if let Some((img, id)) = requested_image(&fw, &devices, ctx.mac, &elems, profile) {
                                    match fw.load_image_bytes(img.id) {
                                        Ok(Some(bytes)) => {
                                            let mac = ctx.mac.unwrap_or([0; 6]);
                                            match fw.record_start(&mac, &img.stored_path, img.size as u32, &img.hash) {
                                                Ok(rid) => fw_record_id = Some(rid),
                                                Err(e) => warn!("[!] firmware record start failed: {}", e),
                                            }
                                            logx::firmware(format!(
                                                "firmware {} download started for {} (Run state)",
                                                img.stored_path,
                                                device::mac_to_str(mac)
                                            ));
                                            fw_upgrade.begin(bytes, IMAGE_BLOCK_SIZE, id);
                                        }
                                        Ok(None) => warn!("[!] image {} missing from disk", img.stored_path),
                                        Err(e) => warn!("[!] cannot read image {}: {}", img.stored_path, e),
                                    }
                                }
                            }
                            if fw_upgrade.session.is_some() {
                                if fw_upgrade.state == firmware::UpgradeState::Announced {
                                    fw_upgrade.start_download();
                                }
                                start_image_transfer(
                                    &mut capdtls,
                                    &mut ctx,
                                    &mut fw_upgrade,
                                    profile,
                                    peer,
                                    seq,
                                )
                                .await?;
                            } else {
                                warn!("[!] from {}: no image available for the download request", peer);
                                let resp = image_data_response(seq, 1, None);
                                let buf = resp.encode_for(frame(profile));
                                capdtls.write(&buf).await?;
                                ctx.set_last_sent(&resp, buf);
                            }
                        }

                        (WtpState::Run | WtpState::ImageData, MsgType::IMAGE_DATA_RESP) => {
                            info!("[<] from {}: image data resp (seq {})", peer, seq);
                            if profile == vendor::profile::VendorProfile::Huawei {
                                handle_huawei_image_data_resp(
                                    &mut capdtls,
                                    &mut ctx,
                                    &mut fw_upgrade,
                                    &huawei_fw,
                                    &mut huawei_piece_index,
                                    profile,
                                    peer,
                                    seq,
                                    &msg,
                                )
                                .await?;
                                continue;
                            }
                            if fw_upgrade.pending_seq != Some(seq) || fw_upgrade.inflight.is_none() {
                                debug!("[<] from {}: image data resp does not ack the in-flight block", peer);
                                continue;
                            }
                            let code = vendor::h3c::result_code(&msg).unwrap_or(0);
                            if code != 0 {
                                warn!("[!] from {}: image data rejected (result {})", peer, code);
                                logx::firmware(format!("firmware transfer to {} aborted (result {})", peer, code));
                                fw_upgrade.abort();
                                continue;
                            }
                            fw_upgrade.pending_seq = None;
                            fw_upgrade.complete_block();
                            if let Some(blk) = fw_upgrade.current().cloned() {
                                send_image_block(&mut capdtls, &mut ctx, &mut fw_upgrade, profile, peer, &blk).await?;
                            } else if fw_upgrade.state == firmware::UpgradeState::AwaitReset {
                                if let Some(id) = fw_record_id.take() {
                                    let _ = fw.mark_done(id);
                                }
                                if ctx.state == WtpState::Run
                                    && profile == vendor::profile::VendorProfile::H3c
                                {
                                    // The AX60 acknowledges a Reset Request that
                                    // lands in the same burst as the last Image
                                    // Data Response but does not act on it, so
                                    // defer it and retry while the session lives.
                                    reset_due = Some(Instant::now() + RESET_DELAY);
                                    reset_attempts = 0;
                                    logx::firmware(format!(
                                        "firmware transfer complete; reset scheduled for {}",
                                        peer
                                    ));
                                    fw_upgrade.reset_sent();
                                } else if ctx.state == WtpState::Run
                                    && profile != vendor::profile::VendorProfile::TpLink
                                {
                                    // Run-state download: the WTP holds the image
                                    // until the administrative Reset Request.
                                    let name = match fw_upgrade.image_id.as_ref() {
                                        Some(id) => id.name.clone(),
                                        None => RESET_IMAGE_NAME.to_vec(),
                                    };
                                    let reset = profile.reset_request(ctx.next_seq(), &name);
                                    let buf = reset.encode_for(frame(profile));
                                    capdtls.write(&buf).await?;
                                    ctx.set_last_sent(&reset, buf);
                                    logx::firmware(format!("firmware transfer complete; reset requested for {}", peer));
                                    fw_upgrade.reset_sent();
                                } else if ctx.state == WtpState::Run {
                                    // TP-Link APs verify, write and reboot on their
                                    // own once the EOF block is acknowledged; a
                                    // Reset Request now could interrupt the flash
                                    // write, so none is sent.
                                    logx::firmware(format!(
                                        "firmware transfer complete for {}; TP-Link AP writes and reboots into the new image",
                                        peer
                                    ));
                                    fw_upgrade.finish();
                                } else {
                                    // Image Data state: the WTP enters Reset itself
                                    // after acknowledging the EOF block.
                                    logx::firmware(format!(
                                        "firmware transfer complete for {}; WTP resets into the new image",
                                        peer
                                    ));
                                    fw_upgrade.finish();
                                }
                            }
                        }

                        (WtpState::Run, MsgType::RESET_RESP) => {
                            info!("[<] from {}: reset resp (seq {})", peer, seq);
                            if pending_cmd.take() == Some(wtpcmd::WtpCmd::Reset) {
                                // UI-issued reset acknowledged; the WTP reboots and
                                // the session drops shortly after.
                                let code = vendor::h3c::result_code(&msg).unwrap_or(0);
                                logx::device(format!(
                                    "WTP {} reset acknowledged (result {})",
                                    device::mac_to_str(ctx.mac.unwrap_or([0; 6])),
                                    code
                                ));
                                ctx.last_sent = None;
                            } else if psk_reset_attempts > 0 && fw_record_id.is_none() {
                                // PSK bootstrap reset acknowledged; the WTP
                                // reconnects with PSK DTLS after rebooting.
                                logx::device(format!(
                                    "WTP {} acked PSK bootstrap reset; reconnecting",
                                    peer
                                ));
                                psk_reset_due = None;
                                psk_reset_attempts = 0;
                                bootstrap_peers.lock().await.remove(&peer.ip());
                                ctx.last_sent = None;
                            } else {
                                // Firmware-driven reset completing the upgrade.
                                if let Some(id) = fw_record_id {
                                    let _ = fw.mark_done(id);
                                }
                                logx::firmware(format!("WTP {} acked reset; upgrade complete", peer));
                                ctx.last_sent = None;
                            }
                        }

                        (WtpState::Run, MsgType::CLEAR_CONFIG_RESP) => {
                            info!("[<] from {}: clear config resp (seq {})", peer, seq);
                            let code = vendor::h3c::result_code(&msg).unwrap_or(0);
                            if pending_cmd == Some(wtpcmd::WtpCmd::Disable) {
                                if code == 0 {
                                    // Defaults restored; now restart the WTP.
                                    logx::device(format!(
                                        "WTP {} cleared to factory defaults; restarting",
                                        device::mac_to_str(ctx.mac.unwrap_or([0; 6]))
                                    ));
                                    pending_cmd = Some(wtpcmd::WtpCmd::Reset);
                                    let reset =
                                        profile.reset_request(ctx.next_seq(), RESET_IMAGE_NAME);
                                    let buf = reset.encode_for(frame(profile));
                                    capdtls.write(&buf).await?;
                                    ctx.set_last_sent(&reset, buf);
                                } else {
                                    warn!("[!] with {}: clear config rejected (result {})", peer, code);
                                    logx::device(format!(
                                        "WTP {} clear configuration rejected (result {})",
                                        device::mac_to_str(ctx.mac.unwrap_or([0; 6])),
                                        code
                                    ));
                                    pending_cmd = None;
                                    ctx.last_sent = None;
                                }
                            }
                        }

                        (WtpState::Run, MsgType::RELEASE_CLIENT_RESP) => {
                            info!("[<] from {}: release client resp (seq {})", peer, seq);
                            let code = vendor::h3c::result_code(&msg).unwrap_or(0);
                            if let Some(wtpcmd::WtpCmd::ReleaseClient(smac)) = pending_cmd.take() {
                                // The station stays visible until the WTP reports
                                // the de-association through its own state events.
                                logx::device(format!(
                                    "client {} released from WTP {} (result {})",
                                    device::mac_to_str(smac),
                                    device::mac_to_str(ctx.mac.unwrap_or([0; 6])),
                                    code
                                ));
                            }
                            ctx.last_sent = None;
                        }

                        _ => debug!("[?] from {}: unhandled state/msg", peer),
                    }
                }
            }

            _ = tokio::time::sleep(sleep_duration) => {
                let now = Instant::now();

                if capdtls.next_timeout().is_some() {
                    capdtls.on_timeout(now).await?;
                }

                // H3C Run-state upgrade: send (or repeat) the Reset Request once
                // the deferred deadline passes. A reset that flashes the image
                // reboots the WTP, so a surviving session means the previous one
                // was not acted on (see RESET_DELAY).
                if let Some(at) = reset_due {
                    if now >= at {
                        let name = fw_upgrade
                            .image_id
                            .as_ref()
                            .map(|id| id.name.clone())
                            .unwrap_or_else(|| RESET_IMAGE_NAME.to_vec());
                        let reset = profile.reset_request(ctx.next_seq(), &name);
                        let buf = reset.encode_for(frame(profile));
                        capdtls.write(&buf).await?;
                        ctx.set_last_sent(&reset, buf);
                        reset_attempts += 1;
                        if reset_attempts < RESET_ATTEMPTS {
                            reset_due = Some(now + RESET_RETRY);
                            logx::firmware(format!(
                                "reset sent to {} (attempt {}, seq {}); retrying in {}s if the WTP keeps the session",
                                peer,
                                reset_attempts,
                                reset.hdr.seq_num,
                                RESET_RETRY.as_secs()
                            ));
                        } else {
                            reset_due = None;
                            logx::firmware(format!(
                                "reset sent to {} (attempt {}, seq {}); no more retries",
                                peer, reset_attempts, reset.hdr.seq_num
                            ));
                        }
                    }
                }

                // PSK bootstrap: restart the WTP after the PSK was delivered so
                // it re-discovers and joins over PSK DTLS.
                if let Some(at) = psk_reset_due {
                    if now >= at {
                        let reset = profile.reset_request(ctx.next_seq(), RESET_IMAGE_NAME);
                        let buf = reset.encode_for(frame(profile));
                        capdtls.write(&buf).await?;
                        ctx.set_last_sent(&reset, buf);
                        psk_reset_attempts += 1;
                        if psk_reset_attempts < RESET_ATTEMPTS {
                            psk_reset_due = Some(now + RESET_RETRY);
                            logx::device(format!(
                                "PSK reset sent to {} (attempt {}, seq {}); retrying in {}s if the WTP keeps the session",
                                peer,
                                psk_reset_attempts,
                                reset.hdr.seq_num,
                                RESET_RETRY.as_secs()
                            ));
                        } else {
                            psk_reset_due = None;
                            logx::device(format!(
                                "PSK reset sent to {} (attempt {}, seq {}); no more retries",
                                peer, psk_reset_attempts, reset.hdr.seq_num
                            ));
                        }
                    }
                }


                let retrans_interval = ctx
                    .last_sent
                    .as_ref()
                    .map(|last| ctx.retrans_interval_for(last.retry_count))
                    .unwrap_or_default();
                if let Some(ref mut last) = ctx.last_sent {
                    if MsgType::is_request(last.msg_type) && now >= last.send_time + retrans_interval {
                        if last.retry_count < ctx.max_retries {
                            last.retry_count += 1;
                            last.send_time = now;
                            warn!("[>] to {}: retransmitting {:?} (seq {}, attempt {})",
                                peer, last.msg_type, last.seq, last.retry_count);
                            // Re-encrypted through DTLS so the peer does not drop
                            // it as a replay (RFC 5415 4.5.3).
                            capdtls.write(&last.buf).await?;
                        } else {
                            error!("[!] with {}: max retries reached", peer);
                            return Err(anyhow::anyhow!("retransmit timeout"));
                        }
                    }
                }
                // Serialized vendor push: release the next frame if the WTP
                // never replied to the one in flight, so one missing reply
                // cannot stall the whole configuration push.
                if !ctx.push_queue.is_empty() {
                    let due = ctx
                        .push_last_sent
                        .is_none_or(|t| now >= t + PUSH_REPLY_TIMEOUT);
                    if due {
                        warn!(
                            "[>] to {}: no reply to serialized push, releasing next ({} left)",
                            peer,
                            ctx.push_queue.len()
                        );
                        for buf in ctx.release_push() {
                            capdtls.write(&buf).await?;
                        }
                    }
                }
                if ctx.state == WtpState::Run
                    && !outstanding
                    && now >= ctx.last_echo_sent + ctx.echo_interval
                {
                    // Active keep-alive: send an Echo Request each interval. It is
                    // not queued in `last_sent` (so unacknowledged echoes do not
                    // force a retransmit loop) — liveness is still gated by the
                    // inbound-traffic deadline below, which tolerates vendor
                    // keep-alives that are not standard Echo Responses. Not sent
                    // while a Request is outstanding (RFC 5415 4.5.3).
                    let echo = CtrlMsg::new(MsgType::ECHO_REQ, ctx.next_seq());
                    let echo_buf = echo.encode_for(frame(profile));
                    capdtls.write(&echo_buf).await?;
                    ctx.last_echo_sent = now;
                    debug!("[>] to {}: echo keep-alive (seq {})", peer, echo.hdr.seq_num);
                }
                // An announced image may keep the WTP quiet for a while: the AX60
                // sleeps 45s on its first entry into the Image Data state before
                // it sends its Initiate Download.
                let allow = if fw_upgrade.state == firmware::UpgradeState::Announced {
                    ctx.echo_interval * 4
                } else {
                    ctx.echo_interval
                };
                if matches!(ctx.state, WtpState::Run | WtpState::ImageData)
                    && now >= ctx.last_seen + allow
                {
                    error!("[!] with {}: echo timeout (no traffic for {}s)", peer, allow.as_secs());
                    return Err(anyhow::anyhow!("echo timeout"));
                }
            }

            cmd = upgrade_rx.recv(), if !outstanding
                && ctx.state == WtpState::Run
                && ctx.push_queue.is_empty()
                && ctx.push_burst.is_empty() => {
                match cmd {
                    Some(firmware::UpgradeCmd::Start {
                        image,
                        name,
                        version,
                        kind,
                        base_version,
                    }) => {
                        info!("[>] to {}: firmware download announced via management plane", peer);
                        if profile == vendor::profile::VendorProfile::Huawei {
                            let hw = HuaweiFwInfo {
                                kind,
                                file_name: name.clone(),
                                version: version.clone(),
                                base_version,
                            };
                            huawei_fw = Some(hw);
                            huawei_piece_index = 0;
                            let image_id = firmware::ImageIdentifier {
                                vendor_id: vendor::huawei::VENDOR_ID,
                                name: version.as_bytes().to_vec(),
                            };
                            fw_upgrade.announce(image, HUAWEI_IMAGE_BLOCK_SIZE, image_id);
                            let req = match kind {
                                firmware::FirmwareKind::Patch => {
                                    vendor::huawei::config_update_request_patch(
                                        ctx.next_seq(),
                                        &version,
                                        0,
                                    )
                                }
                                firmware::FirmwareKind::Full => {
                                    vendor::huawei::config_update_request_full(
                                        ctx.next_seq(),
                                        &version,
                                        0,
                                    )
                                }
                            };
                            let buf = req.encode_for(frame(profile));
                            capdtls.write(&buf).await?;
                            ctx.set_last_sent(&req, buf);
                            logx::firmware(format!(
                                "Huawei {} {} announced to {} for {} update",
                                kind.as_str(),
                                version,
                                peer,
                                if kind == firmware::FirmwareKind::Patch {
                                    "patch"
                                } else {
                                    "full"
                                }
                            ));
                        } else {
                            let name_bytes = name.as_bytes().to_vec();
                            // TP-Link identifies an image by the 14-byte binary
                            // version AC100 extracts from the image, not by its
                            // file name; other profiles keep the textual name.
                            let (vendor_id, payload) = match profile {
                                vendor::profile::VendorProfile::TpLink => (
                                    vendor::tplink::VENDOR_ID,
                                    vendor::tplink::image_version(&name).to_vec(),
                                ),
                                _ => (0, name_bytes.clone()),
                            };
                            let image_id =
                                firmware::ImageIdentifier { vendor_id, name: payload };
                            fw_upgrade.announce(image, IMAGE_BLOCK_SIZE, image_id.clone());
                            // RFC 5415 9.1 (Run state): announce the image in a
                            // Configuration Update Request; the WTP replies and
                            // then asks for the data with Initiate Download.
                            let req = match profile {
                                vendor::profile::VendorProfile::H3c => {
                                    config::config_update(
                                        ctx.next_seq(),
                                        &[],
                                        &[vendor::h3c::ConfigUpdateElem::ImageIdentifier {
                                            vendor_id: vendor::h3c::IMAGE_ID_PREFIX,
                                            name: name_bytes,
                                        }],
                                    )
                                }
                                vendor::profile::VendorProfile::TpLink => {
                                    vendor::tplink::image_update_request(
                                        ctx.next_seq(),
                                        &image_id.name,
                                    )
                                }
                                vendor::profile::VendorProfile::Ruijie => config::config_update(
                                    ctx.next_seq(),
                                    &[BaseElem::ImageId(vendor::ruijie::image_identifier(
                                        &version, &name,
                                    ))],
                                    &[],
                                ),
                                _ => config::config_update(
                                    ctx.next_seq(),
                                    &[BaseElem::ImageIdentifier(
                                        crate::elements::ImageIdentifier::new(0, name_bytes),
                                    )],
                                    &[],
                                ),
                            };
                            let buf = req.encode_for(frame(profile));
                            capdtls.write(&buf).await?;
                            ctx.set_last_sent(&req, buf);
                            logx::firmware(format!(
                                "image {} announced to {} for download",
                                name, peer
                            ));
                        }
                    }
                    None => {}
                }
            }

            cmd = cfg_update_rx.recv(), if !outstanding && ctx.state == WtpState::Run => {
                match cmd {
                    Some(config::ConfigUpdateCmd::Push { elems }) => {
                        info!("[>] to {}: configuration update triggered via management plane", peer);
                        // The LED element has a vendor-specific wire form (H3C tag
                        // 0xfdf4, TP-Link private 57 inside element 37); every
                        // other push keeps the vendor-neutral builder.
                        let h3c_roaming = profile == vendor::profile::VendorProfile::H3c
                            && matches!(
                                elems.as_slice(),
                                [crate::vendor::h3c::ConfigUpdateElem::Roaming(_)]
                            );
                        if h3c_roaming {
                            // AX60 ignores tag 0xfdf7 inside mtype 7. Runtime
                            // roaming changes must use mtype 29 (fe0c/fe1a) and
                            // mtype 33 (fe1b); the other fields come from the
                            // [h3c] settings the session was started with.
                            let enabled = match elems.as_slice() {
                                [crate::vendor::h3c::ConfigUpdateElem::Roaming(v)] => *v != 0,
                                _ => unreachable!(),
                            };
                            let cfg = {
                                let mut cfg = vendor::h3c::H3cRoaming::from_policy(
                                    &roaming_policy.get(),
                                    h3c.forbidden_join != 0,
                                );
                                cfg.enabled = enabled;
                                cfg
                            };
                            // These H3C setters are not acknowledged in the
                            // capture, so they are fire-and-forget: tracking
                            // them in `last_sent` would retransmit forever.
                            for req in [
                                vendor::h3c::set_wlan_roaming_request(ctx.next_seq(), cfg),
                                vendor::h3c::set_wlan_protocol_roaming_request(
                                    ctx.next_seq(),
                                    cfg.ft,
                                ),
                            ] {
                                let buf = req.encode_for(frame(profile));
                                capdtls.write(&buf).await?;
                            }
                        } else {
                            let req = match elems.as_slice() {
                                [crate::vendor::h3c::ConfigUpdateElem::Led(v)] => {
                                    profile.led_update_request(ctx.next_seq(), *v != 0)
                                }
                                _ => Some(config::config_update(ctx.next_seq(), &[], &elems)),
                            };
                            match req {
                                Some(req) => {
                                    // Remember which tags are now outstanding so the
                                    // response handler can confirm (or reject) the push.
                                    cfg_status.mark_pushed(elems.iter().map(|e| e.tag()));
                                    let buf = req.encode_for(frame(profile));
                                    capdtls.write(&buf).await?;
                                    ctx.set_last_sent(&req, buf);
                                }
                                None => {
                                    // No LED carrier (Huawei): skipping keeps the
                                    // status push from carrying an unanswered
                                    // obligation.
                                    info!(
                                        "[i] to {}: LED control has no carrier for {:?}",
                                        peer, profile
                                    );
                                }
                            }
                        }
                    }
                    Some(config::ConfigUpdateCmd::Roaming { policy }) => {
                        info!("[>] to {}: global roaming policy update", peer);
                        match profile {
                            vendor::profile::VendorProfile::H3c => {
                                let cfg = vendor::h3c::H3cRoaming::from_policy(
                                    &policy,
                                    h3c.forbidden_join != 0,
                                );
                                // Fire-and-forget: the setters return no
                                // acknowledgement, so they must not be tracked
                                // in `last_sent` or they would retransmit
                                // forever.
                                for req in [
                                    vendor::h3c::set_wlan_roaming_request(ctx.next_seq(), cfg),
                                    vendor::h3c::set_wlan_protocol_roaming_request(
                                        ctx.next_seq(),
                                        cfg.ft,
                                    ),
                                ] {
                                    let buf = req.encode_for(frame(profile));
                                    capdtls.write(&buf).await?;
                                }
                            }
                            vendor::profile::VendorProfile::TpLink => {
                                let mac = ctx.mac.unwrap_or([0; 6]);
                                let model = devices
                                    .get(mac)?
                                    .and_then(|d| d.model)
                                    .unwrap_or_default();
                                let roam = vendor::tplink::SmartRoam::from_policy(&policy);
                                let (req, tag) =
                                    if vendor::tplink_dms::is_dms_generation(&model) {
                                        (
                                            vendor::tplink::smart_roam_vendor_payload_request(
                                                ctx.next_seq(),
                                                &roam,
                                            ),
                                            MsgElemType::VENDOR_SPECIFIC_PAYLOAD,
                                        )
                                    } else {
                                        (
                                            vendor::tplink::smart_roam_element_87_request(
                                                ctx.next_seq(),
                                                &roam,
                                            ),
                                            87,
                                        )
                                    };
                                cfg_status.mark_pushed([tag]);
                                let buf = req.encode_for(frame(profile));
                                capdtls.write(&buf).await?;
                                ctx.set_last_sent(&req, buf);
                            }
                            vendor::profile::VendorProfile::Huawei => {
                                let mac = ctx.mac.unwrap_or([0; 6]);
                                let wlans = match radios.list_wlans_enabled(mac) {
                                    Ok(wlans) => wlans,
                                    Err(e) => {
                                        warn!(
                                            "[!] to {}: cannot load enabled WLANs for WCTRL: {e}",
                                            peer
                                        );
                                        Vec::new()
                                    }
                                };
                                let mut radio_ids: Vec<u8> = match radios.list_by_device(mac) {
                                    Ok(rs) => rs.into_iter().map(|r| r.radio_id).collect(),
                                    Err(e) => {
                                        warn!(
                                            "[!] to {}: cannot load radios for WCTRL: {e}",
                                            peer
                                        );
                                        Vec::new()
                                    }
                                };
                                for w in &wlans {
                                    if !(1..=16).contains(&w.wlan_id) {
                                        warn!(
                                            "[!] to {}: WLAN slot {}/{} skipped for WCTRL: outside 1..=16",
                                            peer, w.radio_id, w.wlan_id
                                        );
                                        continue;
                                    }
                                    let req = vendor::huawei::wctrl_roaming_vap_request(
                                        ctx.next_seq(),
                                        w.radio_id,
                                        w.wlan_id,
                                        &policy,
                                    );
                                    ctx.push_msg(req.encode_for(frame(profile)));
                                    if !radio_ids.contains(&w.radio_id) {
                                        radio_ids.push(w.radio_id);
                                    }
                                }
                                radio_ids.sort_unstable();
                                radio_ids.dedup();
                                for radio_id in radio_ids {
                                    let req = vendor::huawei::wctrl_roaming_radio_request(
                                        ctx.next_seq(),
                                        radio_id,
                                        &policy,
                                    );
                                    ctx.push_msg(req.encode_for(frame(profile)));
                                }
                                let queued = ctx.push_queue.len();
                                for buf in ctx.release_push() {
                                    capdtls.write(&buf).await?;
                                }
                                info!(
                                    "[>] to {}: {} WCTRL roaming message(s) queued for AirEngine",
                                    peer, queued
                                );
                            }
                            other => {
                                // Ruijie 11r is CLI-only and 11v needs the data
                                // plane; RFC WTPs have no carrier either.
                                info!(
                                    "[i] to {}: roaming policy stored; no AC wire path for {:?}",
                                    peer, other
                                );
                            }
                        }
                    }
                    None => {}
                }
            }

            cmd = wtp_cmd_rx.recv(), if !outstanding && ctx.state == WtpState::Run => {
                match cmd {
                    Some(wtpcmd::WtpCmd::Reset) => {
                        info!("[>] to {}: reset requested via management plane", peer);
                        pending_cmd = Some(wtpcmd::WtpCmd::Reset);
                        let req = profile.reset_request(ctx.next_seq(), RESET_IMAGE_NAME);
                        let buf = req.encode_for(frame(profile));
                        capdtls.write(&buf).await?;
                        ctx.set_last_sent(&req, buf);
                    }
                    Some(wtpcmd::WtpCmd::Disable) => {
                        // Restore defaults first; the Reset Request follows once
                        // the WTP acknowledges the Clear Configuration Response.
                        info!("[>] to {}: clear configuration requested via management plane", peer);
                        pending_cmd = Some(wtpcmd::WtpCmd::Disable);
                        let req = profile.clear_config_request(ctx.next_seq());
                        let buf = req.encode_for(frame(profile));
                        capdtls.write(&buf).await?;
                        ctx.set_last_sent(&req, buf);
                    }
                    Some(wtpcmd::WtpCmd::ReleaseClient(smac)) => {
                        info!("[>] to {}: release client {} requested via management plane",
                            peer, device::mac_to_str(smac));
                        pending_cmd = Some(wtpcmd::WtpCmd::ReleaseClient(smac));
                        let req = vendor::h3c::release_client_request(ctx.next_seq(), smac);
                        let buf = req.encode_for(frame(profile));
                        capdtls.write(&buf).await?;
                        ctx.set_last_sent(&req, buf);
                    }
                    None => {}
                }
            }
        }
    }
}

/// Directory with pre-generated, redistributable identities shared by all vendors.
const DEFAULT_CERT_DIR: &str = "certs/default";

/// Resolves the DTLS identity for a profile: a vendor override under
/// `certs/<vendor>/server.pem` first, then the shared default identity.
fn dtls_identity_path(prof: vendor::profile::VendorProfile) -> std::path::PathBuf {
    let vendor = prof.cert_dir().join("server.pem");
    if vendor.exists() {
        return vendor;
    }
    std::path::Path::new(DEFAULT_CERT_DIR).join("server.pem")
}

/// Builds the DTLS handshake configuration.
///
/// The certificate identity is resolved as vendor override
/// (`certs/<vendor>/server.pem`), then the shared `certs/default/server.pem`.
/// H3C and TP-Link use server-only static-RSA CBC suites; Huawei adds
/// ECDHE-RSA-GCM and, when `psk` is supplied, PSK-AES128-GCM-SHA256 for its
/// PSK bootstrap and session. If no certificate exists at all, a self-signed
/// Ed25519 certificate is used.
fn generate_dtls_config(
    prof: vendor::profile::VendorProfile,
    psk: Option<&str>,
) -> Result<Arc<rtc_dtls::config::HandshakeConfig>> {
    use rtc_dtls::cipher_suite::CipherSuiteId;
    use rtc_dtls::config::ConfigBuilder;
    use rtc_dtls::crypto::Certificate;
    use rtc_dtls::crypto_provider;
    use rtc_dtls::signature_hash_algorithm::SignatureScheme;

    let provider =
        crypto_provider::default_provider().map_err(|e| anyhow!("crypto provider: {e}"))?;

    let identity_path = dtls_identity_path(prof);
    if identity_path.exists() {
        let identity = dtls_local::load_identity_file(&identity_path)?;
        let cert = Certificate::from_signing_key(identity.certificate_chain, identity.signing_key);
        // Static-RSA CBC suites cover the H3C and TP-Link WTPs. The AirEngine
        // firmware offers only ECDHE-RSA-GCM suites on its certificate path
        // (`ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256`), so the
        // one AES-128-GCM suite rtc-dtls implements is added for Huawei.
        let mut cipher_suites = vec![
            CipherSuiteId::Tls_Rsa_With_Aes_128_Cbc_Sha,
            CipherSuiteId::Tls_Rsa_With_Aes_256_Cbc_Sha,
        ];
        if prof == vendor::profile::VendorProfile::Huawei {
            cipher_suites.push(CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_128_Gcm_Sha256);
        }
        if psk.is_some() {
            // AirEngine offers PSK-AES256-GCM-SHA384 and PSK-AES128-GCM-SHA256
            // in method 1; rtc-dtls implements the AES-128 GCM suite.
            cipher_suites.push(CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256);
        }
        let mut builder = ConfigBuilder::default()
            .with_crypto_provider(provider)
            .with_certificates(vec![cert])
            .with_cipher_suites(cipher_suites)
            .with_signature_schemes(vec![
                SignatureScheme::Pkcs1WithSha256,
                SignatureScheme::Pkcs1WithSha1,
            ])
            .with_insecure_hashes(true)
            .with_insecure_verification(true);
        if let Some(key) = psk {
            let key = key.as_bytes().to_vec();
            builder = builder.with_psk(Some(Arc::new(move |_hint: &[u8]| Ok(key.clone()))));
        }
        let config = builder
            .build(false, None)
            .map_err(|e| anyhow!("DTLS config: {e}"))?;
        info!(
            "DTLS identity for {}: {} ({})",
            prof.vendor_name(),
            identity_path.display(),
            if psk.is_some() {
                "PSK + certificate"
            } else {
                "certificate"
            }
        );
        return Ok(Arc::new(config));
    }

    // Fallback: self-signed Ed25519 identity, no client certificate policy.
    //
    // This identity offers only the default ECDHE suites, so a WTP that offers
    // static-RSA CBC suites alone (TP-Link TL-AP1300GI: 0x002f/0x000a) can never
    // negotiate with it - the failure surfaces only later as
    // `ErrCipherSuiteNoIntersection`. The identity is resolved relative to the
    // working directory, so a run that does not carry the cert tree with it lands
    // here, which is why the miss is reported loudly.
    warn!(
        "DTLS identity {} not found (cwd {}); falling back to a self-signed Ed25519 key, \
         which cannot negotiate with WTPs offering only static-RSA CBC suites",
        identity_path.display(),
        std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    );
    let cert =
        Certificate::generate_self_signed(vec!["miniac.local".to_string()], provider.crypto())
            .map_err(|e| anyhow!("self-signed certificate: {e}"))?;
    let mut builder = ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_certificates(vec![cert]);
    if let Some(key) = psk {
        let key = key.as_bytes().to_vec();
        builder = builder
            .with_cipher_suites(vec![CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256])
            .with_psk(Some(Arc::new(move |_hint: &[u8]| Ok(key.clone()))));
    }
    let config = builder
        .build(false, None)
        .map_err(|e| anyhow!("DTLS config: {e}"))?;
    Ok(Arc::new(config))
}
