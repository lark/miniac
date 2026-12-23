# miniac

A CAPWAP Access Controller for multi-vendor access points, written in Rust.

## Status

Early-stage but functional. The H3C AX60 and TP-Link TL-AP1300GI have been
tested on real hardware through join, configuration and Run. Other listed
models and vendors are experimental unless noted otherwise.

## Supported access points

| Vendor | Model | Status |
|---|---|---|
| H3C | AX60 (SWBA1B0) | Tested on hardware |
| TP-Link | TL-AP1300GI-PoE (AC100) | Tested on hardware |
| TP-Link | TL-7AP3602HI / TL-7AP5100HI / TL-7AP5102HI (dms) | Experimental |
| Ruijie | RG-AP120-A | Experimental |
| Ruijie | RG-AP1920 | Experimental |
| Huawei | AirEngine 5773 | Experimental (PSK DTLS onboarding) |

Other models from these vendors supporting FIT mode may work but have not been
verified.

## Features

- CAPWAP discovery over broadcast and unicast, plus a stage-1 discovery helper
  (UDP 10087, enabled by default) for APs that bootstrap before they have an
  address
- DTLS control channel with certificate or PSK cipher suites, automatic
  per-vendor identity selection, out-of-box default certificates, and
  automatic per-device PSK onboarding for Huawei AirEngine APs
- Vendor-aware framing and private message elements: RFC 5415, H3C, TP-Link,
  Ruijie and Huawei
- WLAN and radio configuration with AC-wide templates, per-SSID deployment
  scope (all APs or an experience tier), per-AP overrides, and enterprise
  (802.1X) policies with built-in or external RADIUS, gated by each AP's
  effective capability
- Global roaming policy (802.11k/v/r, band steering, RSSI steering) with a
  per-AP capability preview, pushed through each vendor's own settings where
  supported
- Firmware upload and upgrade (H3C, TP-Link, Ruijie and Huawei image formats)
- Client station tracking, forced disconnect, AP reset/disable and LED control
  (where supported)
- Embedded web UI and REST API: loopback-only plaintext HTTP, optional HTTPS,
  and session-cookie authentication enforced whenever the UI is off-loopback
- Built-in 802.1X authenticator: PEAPv0/MS-CHAPv2, EAP-TLS and
  EAP-TTLS/MS-CHAPv2, or proxying to an upstream RADIUS server
- Local 802.1X CA, certificate issuance and share links for client enrollment
- SQLite persistence for devices, WLAN templates, firmware and upgrade history

## Quick start

Requirements: stable Rust and Linux. No root privileges are needed for the
CAPWAP control port.

```sh
cargo build --release
./target/release/miniac
```

Then open <http://127.0.0.1:8246>. By default the AC accepts CAPWAP peers only
from private and loopback networks. Plaintext HTTP is restricted to loopback;
remote management uses HTTPS.

For a management network, enable HTTPS and set credentials in `miniac.ini`:

```ini
[web]
auth_user = admin
auth_password = change-me
https_addr = 0.0.0.0
```

Then open `https://<ac-address>:8443`. The first HTTPS start creates a
self-signed certificate under `certs/web/`; install a CA-issued certificate for
office deployments (see [Certificates](#certificates)).

## Command line

| Flag | Meaning |
|---|---|
| `-a <cidr[,..]>` | CAPWAP peer allow list (repeatable; replaces the default) |
| `-b <ip[,..]>` | CAPWAP unicast bind address (repeatable; disables broadcast discovery) |
| `-i <iface>` | Bind CAPWAP and stage-1 sockets to one interface |
| `-w [addr:]port` | Loopback HTTP web UI (default `127.0.0.1:8246`; non-loopback addresses are rejected) |
| `-W [addr:]port` | HTTPS web UI (default `127.0.0.1:8443` when enabled); a non-loopback address requires `auth_user`/`auth_password` |
| `-c <file>` | INI file (default `./miniac.ini` when present) |
| `-d <dir>` | Run directory (created if missing); relative runtime paths — `-c`, `-D`, `miniac.db`, `firmware/`, `certs/` — resolve against it |
| `-D <file>` | Plaintext CAPWAP control dump for debugging |

Precedence is CLI flag, then INI value, then built-in default.

## Configuration

Create `miniac.ini` in the run directory (the current directory by default; or
pass `-c`):

```ini
[capwap]
allow = 192.168.5.0/24
# bind = 192.168.5.10
# iface = eth0

[web]
# Plaintext HTTP is loopback-only; use https_addr for remote access.
http_addr = 127.0.0.1
http_port = 8246
auth_user = admin
auth_password = change-me
session_ttl_minutes = 480
# https_addr = 0.0.0.0
# https_port = 8443
# https_cert = /path/to/cert.pem
# https_key  = /path/to/key.pem

[stage1]
# enabled = true
# net = 192.168.5.0/24
# pool_start = 192.168.5.100
# pool_end = 192.168.5.200
# gateway = 192.168.5.1

[h3c]
# ofdma = 7
# mumimo = 7
# band_navigation = 1
```

Startup fails if `[web] http_addr` is not loopback, or if `[web] https_addr` is
off-loopback while `auth_user`/`auth_password` are unset.

## WTP DHCP with dnsmasq

MiniAC has no standard DHCP server: the stage-1 helper listens on UDP 10087
and only answers H3C's private bootstrap, so APs that learn the AC address
from DHCP options need a DHCP server on the WTP VLAN. That server must
identify the WTPs, lease them addresses and return the AC IPv4 address in the
option each AP understands — option 43 for H3C's vendor layout, option 138
for the RFC 5417 CAPWAP list. The dnsmasq configuration below does this with
tags:

```ini
# 1. Tag WTPs that request a CAPWAP discovery option. Some APs send option 43
#    (vendor-specific) or 138 (RFC 5417 CAPWAP AC list) themselves; others only
#    list them in the parameter request list (option 55), so match both forms.
dhcp-match=set:wtp,43
dhcp-match=set:wtp,138
dhcp-match=set:wtp,55,43
dhcp-match=set:wtp,55,138

# 2. Lease range used only by the tagged WTPs.
dhcp-range=tag:wtp,192.168.5.20,192.168.5.40,255.255.255.0,6h

# 3. CAPWAP AC address for the tagged WTPs. Option 138 carries the RFC 5417
#    address list used by TP-Link and other standard CAPWAP clients.
dhcp-option=tag:wtp,138,192.168.5.254

# 4. H3C AX60 reads vendor-specific option 43 instead: 01 07 00 00 01 followed
#    by the AC IPv4 address (one AC, count 1). Require the CAPWAP tag and the
#    H3C vendor class together, so "H3C" alone does not catch switches/phones.
dhcp-vendorclass=set:h3c,H3C
tag-if=set:wtp-h3c,tag:wtp,tag:h3c
dhcp-option=tag:wtp-h3c,43,01:07:00:00:01:C0:A8:05:FE

# 5. Gateway and DNS handed to the WTPs.
dhcp-option=tag:wtp,3,192.168.5.1
dhcp-option=tag:wtp,6,192.168.5.1
```

Notes:

- Replace `192.168.5.254` / `C0:A8:05:FE` with the AC address reachable from
  the WTP VLAN; the two spellings are the same address in text and hex form.
- The `01:07:00:00:01` prefix is the AX60 option-43 layout: sub-option 1,
  length 7 (3 + 4 addresses), two reserved bytes and an AC count of 1. Other
  vendors may use a different prefix or option 138 only.
- Matching option 43/138 presence can also tag non-AP clients on a busy
  network. `dhcp-vendorclass` is substring-based, so step 4 combines it with
  the CAPWAP tag via `tag-if`; apply the same pattern to `wtp` if the lease
  range itself must be restricted.
- `[h3c]` values are numeric flags consumed when an H3C AP joins: `0` omits
  the corresponding element, non-zero values are sent as-is (`band_navigation`
  is not a boolean, so use `1`, not `true`).
- If some APs still use miniac's stage-1 bootstrap, keep `[stage1] enabled`
  and make its `pool_start`/`pool_end` disjoint from the dnsmasq range;
  otherwise set `enabled = false` under `[stage1]`.
- dnsmasq needs root (or `CAP_NET_BIND_SERVICE`) for UDP 67. MiniAC itself
  needs no privileges for the CAPWAP control port (UDP 5246).

## Huawei AirEngine APs

Huawei AirEngine support is experimental and has not been verified on hardware.
AirEngine APs validate the AC certificate on their certificate DTLS path, and
they do not trust miniac's self-signed identity. MiniAC therefore onboards each
Huawei AP with a per-device PSK:

1. Put the AP in FIT mode and make the AC reachable through CAPWAP discovery
   (broadcast/unicast, or the DHCP discovery options used by your AP; see
   [WTP DHCP with dnsmasq](#wtp-dhcp-with-dnsmasq)).
2. On first contact the AP joins over a plaintext CAPWAP control channel. It
   appears as pending in the web UI, and its Join is refused until you click
   Approve. The AP retries automatically; no PSK or certificate has to be
   configured by hand.
3. After approval, the AP's next plaintext Join receives a generated per-device
   PSK in the Change State Event Response. MiniAC then resets the AP. The AP
   reboots automatically and reconnects using PSK DTLS
   (`PSK-AES128-GCM-SHA256`). The PSK is stored with the device record and
   reused on later connections.

Notes and limitations:

- Do not factory-reset an onboarded AP while miniac still holds its PSK record:
  miniac will expect PSK DTLS, and there is no automated recovery or UI action
  to clear the stored PSK yet.
- LED control is not supported for Huawei APs; the web UI disables the LED
  button for them.
- WLANs (open, PSK, WPA3 and 802.1X) are pushed through the standard IEEE
  802.11 WLAN Configuration Request. Enterprise WLANs also use Huawei private
  configuration message 0x0007DB81 (element 37) carrying YANG path/value
  records; the operation bitmask, per-radio/WLAN profile instance names and the
  RADIUS group -> AAA domain -> NAC authentication profile -> VAP binding chain
  follow the AirEngine 5773 YANG models. RADIUS `auth_server` must resolve to
  IPv4 (hostnames are resolved, IPv6 is rejected).
- Per-VAP roaming settings are pushed as WCTRL private TLVs nested in element
  37 (CAPWAP 0x0033DD01): 802.11k (`0x2ED`), 802.11v (`0x2EE`), 802.11r FT
  over-air/over-DS (`0x280`) and band steering (`0x238`). Per-radio WCTRL TLVs
  under message type 7 push smart-roam SNR thresholds (`0x49F`/`0x4A0`/`0x469`,
  mapping miniac's RSSI policy with a -95 dBm noise floor), percentage-based
  rate thresholds (`0x49D`/`0x49E`) and load balancing (`0x462`). PMK-R0/R1
  details and radio channel/width/power settings are not pushed yet; the AP
  keeps its defaults.
- Firmware upload recognizes Huawei `.cc` system images and `.pat` patch
  images. Upgrades use the standard Image Data flow with Huawei vendor id 2011
  and are unverified on hardware.

## Certificates

MiniAC uses three independent certificate sets: CAPWAP DTLS, the web UI and
802.1X.

### CAPWAP DTLS identity

The repository ships a self-signed, redistributable DTLS identity under
`certs/default/server.pem` (RSA-2048, SHA-256). The tested AP families — H3C
AX60 and TP-Link TL-AP1300GI — complete the static-RSA handshake with it.
Huawei AirEngine APs instead onboard with a per-device PSK (see
[Huawei AirEngine APs](#huawei-airengine-aps)); the Ruijie RG-AP120-A uses a
plaintext control channel and the RG-AP1920 uses DTLS.

Resolution order per AP profile:

1. `certs/<vendor>/server.pem` (optional field override)
2. `certs/default/server.pem`
3. Ephemeral Ed25519 fallback (cannot negotiate the static-RSA suites the tested
   APs require, so it is a startup safety net rather than a deployment identity)

The tested H3C and TP-Link WTPs do not verify the AC certificate, so no CA
chain is shipped for them. Huawei AirEngine APs validate the AC certificate and
onboard with PSK DTLS instead (see [Huawei AirEngine APs](#huawei-airengine-aps)).
Authentication is server-only; the AC never requests or validates a client
certificate. See [doc/cert-param.md](doc/cert-param.md) for algorithms, cipher
suites, coverage rationale and regeneration commands.

### Web UI TLS

When `[web] https_addr` is set and `https_cert`/`https_key` are not configured,
MiniAC creates a self-signed pair at `certs/web/cert.pem` and `certs/web/key.pem`
on first start. The certificate covers `localhost`, `127.0.0.1`, `::1`, the bind
address, the host name and the primary IPv4 address.

The startup log prints the certificate SHA-256 fingerprint. While the
auto-generated pair is in use, every start also warns and names
`certs/web/cert.pem.self-signed`. For office deployments, configure a
CA-issued pair instead:

```ini
[web]
https_cert = /etc/miniac/web-cert.pem
https_key  = /etc/miniac/web-key.pem
```

Make sure the certificate SAN covers the name or address users type. After
replacing the pair, delete the `.self-signed` marker to stop the warning.

### 802.1X certificates

The AC runs a local CA under `certs/eap/`:

| File | Purpose |
|---|---|
| `ca.pem`, `ca-key.pem` | Local CA (10 years, created on first use; private key mode `0600`) |
| `client_ca.pem` | CA certificate used to validate EAP-TLS supplicants |
| `server.pem`, `server-key.pem` | CA-issued server identity for PEAP/TTLS/TLS (preferred) |
| `cert.pem`, `key.pem` | Self-signed fallback server identity, created when `server.pem` is absent |

Issue the server identity with `POST /api/dot1x/certs/server`, and client
certificates with `POST /api/dot1x/certs` (the common name is the user name).
PEAP/TTLS clients validate the server certificate, so install an issued
`server.pem` for production and let clients trust the CA, downloadable from
`GET /api/dot1x/certs/ca`. A newly issued certificate takes effect without
restarting the AC. Each certificate can be downloaded as PEM, private-key PEM
or a PKCS#12 bundle. The bundle contains the leaf certificate, its key and the
CA. One global import password protects every bundle; a random one is generated
on first start and is shown after unlocking a share link. Change it with
`PUT /api/dot1x` (`p12_password`) before handing out bundles. The API masks
stored secrets, so set a value you know if you plan manual imports.

EAP users are stored in the database. Add them with `POST /api/dot1x/users`;
`allow_tls` enables EAP-TLS for that user. Revoking a certificate makes it
invalid for EAP-TLS authentication and blocks its download, bundle and share
creation.

### Certificate share links

`POST /api/dot1x/certs/{serial}/shares` creates a link for an end user:

- `present` — no PIN, valid for 10 minutes, one download. Use it while the user
  is in front of you; the link is revoked after the bundle is fetched.
- `remote` — valid for 24 hours by default, protected by a six-digit PIN with
  five attempts. The PIN is returned once when the link is created; a correct
  PIN opens a 10-minute download session.

The link does not require a web login; treat it as a bearer credential and
publish share links over HTTPS. While the link is live, the CA is available at
`/api/share/{token}/ca` and the bundle at `/api/share/{token}/bundle`; both use
the scheme of the request. Revoked or expired links return 404. A `present`
link is claimed atomically before the bundle is built, so only one request can
receive it. The import password is returned only after the PIN check (or
immediately for `present` links).

## Runtime files

Relative paths are resolved against the run directory (`-d`, default: the
current directory):

`miniac.db`, SQLite database (devices, WLAN templates, firmware, upgrade history and device PSKs), created on first start
`miniac.ini`, Optional configuration file
`certs/default/`, `certs/<vendor>/`, CAPWAP DTLS identities
`certs/web/`, Web UI TLS identity, created on first HTTPS start
`certs/eap/`, 802.1X CA, trust anchor and server identity
`firmware/`, Uploaded AP firmware images

## Web API

The UI is served from `/`; the REST API lives under `/api`:

- `GET /api/session`, `POST /api/login`, `POST /api/logout`
- `GET /api/devices`, `GET|PUT /api/devices/{mac}`, `POST /api/devices/{mac}/approve`
- `GET /api/devices/{mac}/wlans`, `POST` to apply a WLAN per AP
- `GET|PUT /api/devices/{mac}/radios/{radio_id}` for H3C per-radio headers
- `GET /api/stations`, `POST /api/devices/{mac}/stations/{smac}/disconnect`
- `GET|POST /api/profiles`, `GET /api/radios`
- `GET|POST /api/firmware`, `POST /api/devices/{mac}/upgrade`
- `POST /api/devices/{mac}/config-update`, `/reset`, `/disable`
- `GET /api/wcfg`, `PUT /api/wcfg/global/radio/{band}`, `POST /api/wcfg/commit`
- `GET /api/roaming/plan` (dry-run capability plan), `GET|PUT /api/roaming/policy`
- `GET /api/events`
- `GET|PUT /api/dot1x`, `GET|POST /api/dot1x/users`, `DELETE /api/dot1x/users/{username}`
- `GET|POST /api/dot1x/ssids`, `DELETE /api/dot1x/ssids/{ssid}`
- `GET|POST /api/dot1x/certs`, `POST /api/dot1x/certs/server`, `GET /api/dot1x/certs/ca`
- `GET /api/dot1x/certs/{serial}`, `POST /api/dot1x/certs/{serial}/revoke`
- `GET /api/dot1x/certs/{serial}/cert`, `/key`, `/bundle`; `POST /api/dot1x/certs/{serial}/shares`
- `GET /api/dot1x/shares`, `DELETE /api/dot1x/shares/{id}`
- Public share links: `GET /api/share/{token}`, `POST /api/share/{token}/unlock`,
  `GET /api/share/{token}/bundle`, `GET /api/share/{token}/ca`

The authenticator configuration, user and PKI endpoints are API-only; the SSID
editor can choose an 802.1X akm and its RADIUS source, but does not manage
users or certificates.

The web UI supports cookie-based authentication. Set both `auth_user` and
`auth_password` under `[web]`; this is mandatory when `https_addr` is not
loopback, otherwise startup fails. When authentication is configured,
unauthenticated browser requests are redirected to `/login`; unauthenticated
API requests get `401` with `{"error":"authentication required"}`. A successful
login sets an `HttpOnly`,
`SameSite=Strict` session cookie with `Max-Age` equal to `session_ttl_minutes`
(default 480); `Secure` is added when the browser-facing scheme is HTTPS. Five
consecutive failures lock login for 60 seconds. Sessions live in memory, so
restarting the AC logs everyone out, and logged-out or expired tokens are
rejected immediately. API responses carry `Cache-Control: no-store`.

For scripts, keep a cookie jar:

```sh
curl -c cookies -d 'username=admin&password=change-me' \
  http://127.0.0.1:8246/api/login
curl -b cookies http://127.0.0.1:8246/api/devices
```

Loopback-only HTTP may run without credentials. Any off-loopback listener
requires HTTPS and credentials; startup refuses anything else. A same-host
reverse proxy may terminate TLS and forward to the loopback HTTP listener, but
it must send `X-Forwarded-Proto: https` so generated links and cookies use
HTTPS. Restrict the INI file to the service account (`chmod 600`).

## Documentation

- [doc/cert-param.md](doc/cert-param.md) — DTLS identity parameters and coverage
- [doc/radio-settings-coverage.md](doc/radio-settings-coverage.md) — vendor radio settings matrix
- [doc/vendor-messages-elements.md](doc/vendor-messages-elements.md) — vendor private messages and elements (TP-Link, H3C, Ruijie, Huawei)
- [doc/rfc5415.txt](doc/rfc5415.txt), [doc/rfc5416.txt](doc/rfc5416.txt) — protocol references

## Development

Build, test and repository layout notes are in
[doc/development.md](doc/development.md).

## Limitations

- Only the H3C AX60 and TP-Link TL-AP1300GI have been tested on hardware; the
  other listed models and vendors are experimental.
- DTLS is server-only; the static-RSA suites used by the tested H3C and
  TP-Link firmware provide no forward secrecy. Huawei APs use PSK DTLS.
- Roaming is pushed through each vendor's own settings (H3C and TP-Link APs
  only; Ruijie, Huawei and RFC WTPs keep the policy without a wire path);
  standard 802.11k neighbor reports and 802.11v BSS transition requests are
  not sent by the AC.
- The 802.1X authenticator, user management and PKI are API-managed: the
  embedded UI can choose an 802.1X akm and its RADIUS source, but does not
  manage users or certificates. The capability gate rejects AP models that
  cannot express the selected policy.
- Plaintext HTTP is loopback-only; any off-loopback listener requires HTTPS and
  credentials. Sessions are invalidated by a restart.

## License

GPL-2.0. See [LICENSE](LICENSE).
