# CAPWAP Private Message Types and Elements (TP-Link / H3C / Ruijie / Huawei)

Copyright (c) 2026  Wang Jian

Known private message types and element definitions for TP-Link AC100 / TL-AP1300GI
(and the dms generation), H3C AX60 / M60, Ruijie FIT APs and Huawei AirEngine.

Terminology: *message type* is the CAPWAP header `Type` field of a message
(Discovery/Join/Config Status/…); *element tag* is the 16-bit TLV tag inside a message body.
Both are given as either decimal or `0x…` hex.

Source column:

- `wire` — confirmed from lab captures of the vendor's AC and WTP sessions.
- `code` — derived from AC/WTP firmware disassembly or from the miniac implementation, not yet
  observed on the wire.

Fields whose semantics or layout are still uncertain are marked `?`.

## 1. Carriage and framing differences

| Item | TP-Link AC100/AP1300GI | H3C Mini M60/AX60 |
| --- | --- | --- |
| Private element carriage | nested inside RFC 5415 element 37 (Vendor Specific Payload) | private tags sit directly in the top-level element stream |
| VSP value layout | `[vendor u32 = 0x12345678][rsv u16][id u16][len u16][value]` | n/a |
| Control header | base 8B + Type 4B + Seq 1B + MsgElemLen 2B + Flags 1B | base 8B + Type 4B + Seq **4B** + MsgElemLen 2B + Flags 1B |
| First element offset | 16 | 19 |
| MsgElemLen | counts the bytes after Seq (= 3 + Flags + elements) | self-inclusive (= 3 + elements) |
| Message type (header `Type` field) | identical to RFC 5415 | mostly identical, plus private 139 / 145 / 146 |

### 1.1 The VSP `rsv` field

`rsv` is not a reserved word but a group/sub-table selector: the same `id` means different things
under different `rsv` values. Observed values (`wire`):

| rsv | ids seen |
| --- | --- |
| `0x0000` | 0, 5, 30, 32, 33, 35, 37, 39, 44, 56, 57, 64, 65, 81, 91 |
| `0x0008` | 8 (rsv equals id; `code`) |
| `0x0026` | 38 (rsv equals id) |
| `0x003a` | 58 (rsv equals id) |
| `0x003b` | 60, 61 `?` (group semantics unknown) |

## 2. TP-Link (TL-AC100 / TL-AP1300GI)

### 2.1 Private TLVs inside element 37

| id | Name | Value layout | Direction / message type | Source |
| --- | --- | --- | --- | --- |
| 0 | `?` | 4B; `00010001` at Join | AP→AC message type 3 | wire |
| 5 | AP base parameters | 2 × u32; instance `(300, 5)`, field semantics `?` | AC→WTP message type 6 (rsv 0) / message type 7 | wire |
| 6 | Channel state | `?` | — | code |
| 7 | Add MAC ACL entry | AC100 appends a fixed 2B `00 30` to every WLAN push `?` | AC→WTP, message type 0x33DD01 | code |
| 8 | MAC Operation (private) | 20B; `:00 :01` prefix + per-radio variant byte (radio 1 `06`, radio 2 `09`) | AC→WTP message type 7 (rsv 0x0008) | code |
| 9 | WSRV_PARA (WLAN security parameter) | see 2.2 | AC→WTP, message type 0x33DD01 | code |
| 13 | Clear / statistics counter request | `?` | — | code |
| 20 | Transparent data request | `?` | — | code |
| 27 | AC information | `?` | — | code |
| 30 | WLAN list the WTP holds | `[u32 ?][u32 count]` then `count` records of `[u8 radio][32B SSID]`; observed `00000001 00000002` + radio 1 `"miniac"` + radio 2 `"miniac"`, and `…00000000` for a WTP holding nothing; rides the Configuration Status Request (message type 5) and is the AC's basis for skipping a redundant push | wire |
| 31 | Station list | `?` (the station list actually rides top-level tag 51, see 2.3) | — | code |
| 32 | `?` | 4B; `00000014` (20) in both Join and Echo `?` | AP→AC message type 3 / message type 13 | wire |
| 33 | `?` | 32B = 8 × u16 pair `(1,0) … (8,0)`, likely a WLAN slot table `?` | AP→AC message type 13 | wire |
| 35 | Reset mask | u32; plain restart `00000001` | AC→WTP message type 17 | wire |
| 37 | AP resource info | 5B `[radio u8][band type u8][channel u8][power u16]`; band type `06` = 2.4G, `09` = 5G (same selector as private 8 / the radio record); instances radio 1 `01 06 06 000d` (2.4G, ch 6, 13) and radio 2 `02 09 95 000f` (5G, ch 149, 15) | AP→AC message type 9 | wire |
| 38 | SPEC_MSG_SW (supported special messages bitmap) | 2 × u32; instance `(0x6e, 0x6e)` | AC→WTP message type 6 (rsv 0x0026) | wire |
| 39 | Config type | 4B; instance `00000001` | AC→WTP message type 4 | wire |
| 44 | `?` | 4B; `00000001` at Join | AP→AC message type 3 | wire |
| 48 | Wired VLAN (primary form) | `?` | AC→WTP message type 7 | code |
| 56 | AP LED status | 4B; measured `00000001` / `00000000` | AP→AC message type 13 | wire |
| 57 | AP LED operation | 4B; measured `00000000` | AC→WTP message type 7 | wire |
| 58 | `?` (rsv 0x003a) | 4B `01 28 08 0a` | AC→WTP message type 6 | wire |
| 60 | AP offline behaviour / report period | 24B: `[radio u32][period u32]` + 16B zeros; instance `(1, 120)`; trailing 16B semantics `?` | AC→WTP message type 6 (rsv 0x003b) | wire |
| 61 | AP_USER | 128B: two 21B runs of `"92C37C67D7AD3FC"` + zeros `?` | AC→WTP message type 6 (rsv 0x003b) | wire |
| 64 | `?` | 4B; measured `00000001` | AP→AC message type 9 | wire |
| 65 | AP configuration checksum | 16B; measured all-zero `?` | AP→AC message type 9 | wire |
| 67 | Wired VLAN (alternate form) | `?` | AC→WTP message type 7 | code |
| 68 | AP trunk | u32 `?` | AC→WTP message type 7 | code |
| 81 | AP capability / board blob | 128B; contains `"TL-AP1300GI-PoE"`, a version, `5EDB2E…` and per-radio records `?` | AP→AC message type 3 | wire |
| 91 | AP firmware id | 17B; measured `6f3427d6 ab86fb68 f525813c 4759edee 00` `?` | AP→AC message type 3 | wire |

### 2.2 Private 9 (WSRV_PARA) security parameter layout (`code`)

```
 0  radio id
 1  WLAN id
 2  VLAN id            (u16)
 4  max users          (u16)
 6  network type        (AC100 sends 1)
 7  client isolation
 8  security option     (1 = PSK; the AC100-generation WTP rejects other values,
                         so an open WLAN omits the element. The dms generation
                         adds 2 = enterprise and 4 = new PSK, see 2.2.1)
 9  auth type           ┐
10  cipher              │ security option PSK
11  rekey period  (u32) │
15  key length    (u16) │
17  PSK                 ┘
```

The AC firmware also assembles two other security options
(`cw_priv_wsrv_para_new_assemble`, uac 0xe20c0): option 2 is WEP, and option 3
(`wpa`, 802.1X) appends a 135-byte block of four `[flag u8][32B value]` records
after the auth/cipher bytes. The verified TL-AP1300GI firmware (V2.0 1.0.6)
parser at 0x44ecd0 reads the 9-byte header into a 36-byte WLAN record and
accepts option 1 only, so miniac does not emit an option-3 block to that
generation.

### 2.2.1 dms generation (TL-7AP3602HI V3.x, TL-7AP5100HI, TL-7AP5102HI) (`code`)

The dms firmware keeps message type `0x0033DD01` and the 9-byte header, but its
`SEC_OPTION` payload (vendor payload type 9, parse handler 0x000ef924 on the
3602 / 0x000de4c0 on the 5100-5102, data size 0x000ef62c / 0x000de190) adds an
enterprise form: security option 2 followed by the RADIUS endpoint. This is a
different encoding from the `wpa` option 3 that the TL-R5408PB-AC `uac`
assembles for its own generation, so the two are not interchangeable. Type 99
(`NEW_SEC_OPTION`, 0x000efb94 on the 3602 / 0x000de720 on the 5100-5102)
carries IPv6 endpoints and three address/port triples; miniac emits it but no
wire capture exists yet.

| sec option | layout after the 9-byte header |
| --- | --- |
| 0 open | element omitted entirely |
| 1 PSK | `auth u8, cipher u8, rekey u32, key length u16, PSK` |
| 2 enterprise (type 9) | `auth u8, cipher u8, rekey u32, server IPv4 (4B), auth port u16, secret length u16, secret` |
| 4 PSK (new) | same as option 1 (the WTP's key offset is unchanged); `CWManageAddWlan` stores it as security mode 3, i.e. WPA2-PSK/WPA3-SAE mixed. Neither generation has a SAE-only mode, so `Akm::Sae` is not encodable and is dropped |
| 2 enterprise (type 99) | `auth u8, cipher u8, rekey u32`, then three `[family u8][address]` endpoints (`1` = IPv4/4B, `2` = IPv6/16B), then auth port u16, accounting port u16, reserved port u16, secret length u16, secret |

`tplink-dms` emits type 9 for PSK and IPv4 enterprise WLANs, and type 99 only
when the RADIUS endpoint is IPv6 (type 9 has no IPv6 field). No dms security
payload carries 802.11w: a PMF-required policy (and `FtDot1x`, which needs an
AC-side PMK relay) is dropped rather than pushed with weaker security. The
private-9 `max users` field is a u16 and the 5100/5102 radios admit 256 stations,
so `tplink-dms` clamps to 256 (the AC100 path keeps 100).

The dms WTP also parses a different Add WLAN (1024) value from the AC100
generation: `CWParseAddWlanValue` (0x0010a640 on the 3602, 0x000ee864 on the
5100/5102) consumes a 19-byte prefix (radio, WLAN, capability u16, key
index/status u16, key length u16, group TSC u32, reserved u16, then the QoS,
auth, MAC-mode, tunnel and broadcast bytes) before the SSID, where AC100 sends
17. `tplink-dms` emits this form; `tplink` keeps the AC100 form.

The Configuration Status Response (message type 6) keeps the same base elements
on both generations (`CWParseConfigureResponseMessage` 0xa64dc accepts 2, 3, 12,
16, 23, 32, 37, 40), but the save path
(`CWSaveConfigureResponseMessage` 0xa6a8c) reads the private ids with different
meanings than AC100: 5 = `CLIENT_KEEP_ALIVE`, 38 = `SW_INFO`, 58 = `TPS_INFO`
(absent on the 5100/5102), 60 = `OFFLINE_SELF_MNGR`, 61 = `USR_PASSWORD`. Only
private 5 is shared in both meaning and length (the save path hands its 8-byte
value to `CWManageIdleTimeout`), so `tplink::config_status_response` sends just
that record when the peer is a dms WTP; the AC100-only records are omitted
instead of being reinterpreted.

### 2.3 TP-Link top-level tags outside element 37

| Element tag | Name | Value layout | Source |
| --- | --- | --- | --- |
| 51 (0x0033) | Station report | `[radio u8][count u32]` followed by `count` records of `[6B MAC][1B ?]`; with no station the value is only 5B (`0100000000`); rides the WTP Event Request (message type 9) | wire |
| 52 (0x0034) | `?` | never seen in any capture | code |
| 77 (0x004d) | `?` | never seen in any capture | code |
| 1024 (0x0400) | Add WLAN (RFC 5416) | see 2.4 | code |
| 1027 (0x0403) | Delete WLAN (RFC 5416) | 2B `[radio][wlan]`; **destructive**: sending it for two unused slots left the next Configuration Status Request reporting zero saved WLANs, so on this WTP it clears the saved WLAN table rather than the named slot, and AC100 never sends it | wire (effect) |
| 1028 (0x0404) | Radio channel record | 19B; byte 0 = radio, byte 2 = channel (0 = ACS) | code |
| 1030 (0x0406) | Radio TX record | 16B | code |
| 1041 (0x0411) | MAC Operation | 4B `[radio][0][0][variant]` (variant `06`/`09` as above) | code |
| 1046 (0x0416) | Station Event Type | 16B; tail `64 43 4e 20` | code |
| 1048 (0x0418) | WTP Radio Info | 5B `[radio][u32 state]`, one per radio at Join | wire |

`0x0404`/`0x0406` are TP-Link's own tags with a different purpose from the RFC 5416 numbers
`0x0411`/`0x0416`. The `0x0033DD01` family is described in 2.5.

### 2.4 Add WLAN (1024) value layout (`code`)

AC100 generation (TL-AP1300GI); the dms generation consumes a 19-byte prefix instead, see
2.2.1.

```
 0  radio id
 1  WLAN id
 2  capability word   (u16; AC100 sends 0x8000)
 4  key index/status + key length + group TSC + QoS/auth/MAC  (13B, all zero from AC100)
17  tunnel flag       (AC100 sends 0x01; required to light the WLAN)
18  broadcast flag    (1 = SSID visible, 0 = hidden)
19  SSID              (to the end of the value)
```

The trailing `01 01` pair is what actually brings the WLAN up: with capability 0x0001 and both
trailing bytes zero the WTP answers 0x0033DD02 with success but never puts the SSID on the air.
miniac sends `01` for the tunnel flag and follows the WLAN's broadcast setting for byte 18.

### 2.5 TP-Link private message types

| Message type | Name | Notes |
| --- | --- | --- |
| 0x0033DD01 | WLAN Configuration Update Request | pushes WLANs while the WTP runs; the RFC message type 7 path cannot carry WLANs (the WTP parser accepts private elements only and drops 1024/1027) |
| 0x0033DD02 | WLAN Configuration Update Response | element 33 = Result Code |

## 3. H3C (AX60 / M60)

### 3.1 Private top-level tags

| Element tag | Name | Value layout | Direction / message type | Source |
| --- | --- | --- | --- | --- |
| 0x0418 (1048) | Join contract element `?` | 5B; miniac fills zeros per the real AC template; anything other than exactly 5B makes the WTP drop the whole request | AC→WTP Discovery Response | code |
| 54 (0x0036) | WTP MAC | bare 6B; H3C does not use the RFC WTP Board Data (38) for the MAC | AP→AC | code |
| 65 (0x0041) | Release Client MAC | bare 6B; the station MAC the AC wants evicted | AC→WTP message type 139 | code |
| 0xFDE8 | WLAN configuration element | see 3.3 | AC→WTP message type 6 | code |
| 0xFDF0 | Keep-alive interval | u32 | AC→WTP message type 7 | code |
| 0xFDF1 | WLAN batch (runtime WLAN push) | opaque blob `?` | AC→WTP message type 7 | code |
| 0xFDF2 | AP name | NUL-terminated string | AC→WTP message type 7 | code |
| 0xFDF4 | LED switch: `0` = all LEDs off (`led_control stop`), non-zero = normal indication (`led_control restart`) | u32, exactly 4B | AC→WTP message type 7; also in the message type 6 snapshot | code |
| 0xFDF5 | Telnet | u32 | AC→WTP message type 7 | code |
| 0xFDF7 | Roaming | u32 | AC→WTP message type 7 | code |
| 0xFDF9 | Channel | 2B `[radio][channel]` | AC→WTP message type 7 | code |
| 0xFDFA | Power | 5B `[radio][power u32]` | AC→WTP message type 7 | code |
| 0xFE06 | AC address change (private twin) | 4B IPv4; the RFC-side tag is 0x003E | AC→WTP message type 7 | code |
| 0xFE0B | AP password | 96B = 3 × 32B slots `[type][password][prompt]`; type `1` = follow the AC login password | AC→WTP message type 6 | code |
| 0xFE0C | `?` | 16B; miniac template encoding `00000000 ffffffb5 00000000 ffffffb0` `?` | AC→WTP message type 6 | code |
| 0xFE0D | `?` | 4B zeros `?` | AC→WTP message type 6 | code |
| 0xFE1A | `?` | 4B `000004b0` (1200, miniac template value) `?` | AC→WTP message type 6 | code |
| 0xFE1B | `?` | 4B zeros `?` | AC→WTP message type 6 | code |
| 0xFE20 | Channel utilization report | 2B `[2.4G util%][5G util%]`; the AP retransmits with a fixed seq every 10s until the AC answers Result Code 0 to clear the pending entry | AP→AC message type 145 (reply 146) | code |
| 0xFE28 | OFDMA / MU-MIMO switches | 12B; word 1 = OFDMA, word 2 = MU-MIMO; not sent when both are zero | AC→WTP message type 6 | code |
| 0xFE31 | Band navigation (LBD) switch | 4B u32; not sent when zero | AC→WTP message type 6 | code |

### 3.2 Elements reusing RFC tag numbers with private value layouts (M60 template)

| Element tag | RFC name | H3C value layout |
| --- | --- | --- |
| 2 | AC IPv4 List | 2 × u32 (own control address + peer address) |
| 3 | AC IPv6 List | 2 × 16B |
| 12 | CAPWAP Timers | `[0x14, 0x0a]` `?` (20 / 10 s) |
| 16 | Decrypt Error Report Period | 2B; miniac template `01 0078` |
| 23 | Idle Timeout | u32; miniac template `0000000a` |
| 32 | Radio Operational State | 3B per record `[radio][state][?]` `?` |
| 40 | WTP Fallback | 1B `0x00` |
| 55 | `?` (not an RFC number) | 6B interface MAC |

### 3.3 0xFDE8 WLAN element value layout (`code`)

A single element must cover both bands, in this order:

```
[7 × u32 BE]  2.4G radio header (enable / wlan id / power / mode / radio id / channel …)
[records]     "SSID-" anchored 2.4G WLAN records
[7 × u32 BE]  5G radio header (also the element's trailing field; its enable word gates 5G)
[records]     "5G-SSID-" anchored 5G WLAN records
```

Each record:

```
[33B anchor][u32 enable][33B SSID name][4 × u32][u32 encrypt][if enc != 0: 65B PSK][u32 cipher][u32 wpa-period]
```

### 3.4 H3C private message types

| Message type | Name | Notes |
| --- | --- | --- |
| 139 | Release Client by AC Request | a single element (tag 65) carries the station MAC; any value other than 6 bytes is rejected |
| 145 / 146 | WTP channel utilization report / ack | element 0xFE20 |

## 4. Ruijie (RG-AP120-A / RG-AP1920)

RG-AP120-A uses a plaintext CAPWAP control channel; RG-AP1920 is DTLS-capable.
Private configuration rides bare top-level elements (`{u16 vsp_id, u16 len, value}`)
or the RFC Vendor Specific Payload (element 37).

| Element / VSP | Name | Value layout | Direction | Source |
| --- | --- | --- | --- | --- |
| 0x33DD01 message type | WLAN configuration update | standard Add WLAN element (1024) per WLAN | AC→WTP | code |
| 0x33DD02 message type | WLAN configuration update response | element 33 = Result Code | WTP→AC | code |
| VSP 0x13EB | Per-STA RIPT PMK/state sync | opaque; not a WLAN configuration channel | WTP→AC | code |

## 5. Huawei (AirEngine 5773)

Huawei AirEngine APs validate the AC certificate on the certificate DTLS path and
onboard through a per-device PSK bootstrap.

| Item | Layout / semantics | Source |
| --- | --- | --- |
| Discovery Response sub-TLV 0x07DA `DtlsSwitch` | u32; 0 = plaintext bootstrap, 1 = start DTLS | code |
| Discovery Response sub-TLV 0x07EF `DtlsMethod` | u32; 1 = GCM PSK (`PSK-AES128-GCM-SHA256`) | code |
| Discovery Response sub-TLV 0x00B0 `DtlsNoAuth` | u32; 1 in secure mode so the enhanced branch attempts DTLS | code |
| PSK provisioning TLV 0x0FF4 | PSK bytes (6–32 ASCII characters) delivered in plaintext Join/Change State before reset | code |
| Private WLAN configuration message type 0x0007DB81 (response 0x0007DB82) | vendor id 2011 payload carrying element 37: `u32 header` followed by records `{op u32, path len u32, path, value len u32, value}` (all big-endian) | code + firmware reverse |
| Standard WLAN Configuration Request (message type 0x0033DD01, element 1024) | IEEE 802.11 WLAN configuration for open/PSK/WPA3/802.1X SSIDs | code |
| WCTRL VAP roaming request (message type 0x0033DD01, element 37) | `u32 vendor id (2011)` + 16-byte WCTRL object header + nested TLVs `{tag u16, len u16, value}` | code + firmware reverse |
| Image Identifier vendor id 2011 | standard Image Data upgrade flow; firmware `.cc`/`.pat` version in the file header | code |

Private configuration operation bitmask (parsed from the firmware's `#` path
prefix by libconf `conf_parse_confd_path`):

| Letter | Bit | Meaning |
| --- | ---: | --- |
| `C` | `0x01` | create |
| `D` | `0x02` | delete |
| `U` | `0x04` | update |
| `M` | `0x10` | modify |
| `B` | `0x20` | base |
| `S` | `0x40` | set |

Combined prefixes are bitwise ORs (`#CU = 0x05`, `#BD = 0x22`, `#BU = 0x24`).
Profile instances are not separate fields: they are YANG list predicates in the
path, using key `profile-name`, for example
`/huawei-wlan-ssid-profile:wlan-ssid-profile/ssid-profiles/ssid-profile[profile-name=<name>]/ssid`.
The same key selects entries in `ssid-profile`, `security-profile`, `vap-profile`
and the radio 2G/5G profile lists. Enterprise profiles include both the radio and
WLAN slot in their names (`miniac-{ssid,sec,vap,radius,dot1x,nac,auth,dom}-<radio>-<wlan>`)
so the same slot number on 2.4G and 5G does not collide. The private stream
creates the RADIUS server group, 802.1X access profile, AAA authentication
scheme/domain and NAC authentication profile before binding the VAP to that NAC
profile (`binding-authentication-profile` is a leafref to
`/hw-nac:nac/authentication-profiles/authentication-profile/name`). The RADIUS
`auth_server` must resolve to IPv4 because the AP's server list is
`radius-server-ipv4`; hostnames are resolved and IPv6 is rejected.

### WCTRL roaming TLVs (FIT push carrier)

802.11k/v/r and band steering are not part of the private record stream above;
the AP decodes them from WCTRL TLVs nested in the same Vendor Specific Payload
(37) of a WLAN Configuration Request (0x0033DD01):

```
element 37 value:
  u32  vendor id = 2011
  u8[16] WCTRL object header:
    byte 0: objType (1 = radio, 2 = VAP)
    byte 1: wlanId  (1-based, VAP only)
    byte 2: radioId (0-based; AP validates <= 5)
    byte 3: operType
    bytes 4..7:  objId (u32 BE)
    bytes 8..11: apId  (u32 BE)
    bytes 12..15: reserved (u32 BE)
  nested TLVs: [tag u16 BE][len u16 BE][value]
```

For a VAP object the AP derives `vapId = radioId * 16 + wlanId - 1` (0..=95).
miniac's radio numbers are one-based, so `radio_id - 1` is sent as `radioId`.
The TLVs encoded by miniac are:

| Tag | Value | Meaning |
| --- | --- | --- |
| `0x0238` | 1 byte `0/1` | band steering switch |
| `0x0280` | 4 bytes `[ftSwitch, reassocTimeout, privateFt, overDs]` | 802.11r FT configuration; `reassocTimeout = 1` default; miniac sets `overDs = ftSwitch` so both over-air and over-DS are advertised |
| `0x02ED` | 1 byte `0/1` | 802.11k RRM switch |
| `0x02EE` | 1 byte `0/1` | 802.11v BTM switch |

The FT payload is expanded by the AP into its 8-byte VAP FT config: bitmap bit 0
is the FT switch, bit 1 is over-DS, byte 4 is private FT and byte 5 is the
reassociation timeout; the AP then updates the RSN AKM bits for FT-PSK/FT-EAP.

Per-radio steering uses CAPWAP Configuration Update Request (message type 7)
with the same element 37 envelope and an object header of `objType = 1`
(`radioId` 0-based, `wlanId` 0):

| Tag | Value | Meaning |
| --- | --- | --- |
| `0x0462` | 4 bytes `u32 BE` | load-balance switch; miniac keeps it enabled (`1`, AP default) |
| `0x0469` | 8 bytes `[highMargin, 0...]` | smart-roam SNR margin in dB |
| `0x049F` | 8 bytes `[switch, snrThreshold, 0...]` | smart-roam SNR threshold |
| `0x04A0` | 8 bytes `[switch, kickoffSnr, 0, 0, highMargin, 0, 0, 0]` | quick-kickoff SNR record; AP reorders into its 8-byte radio config |
| `0x049D` | 8 bytes `[switch, 0, threshold u16 BE, 0, 0, 0, 0]` | smart-roam rate threshold (percent, 1..=100) |
| `0x049E` | 8 bytes `[switch, 0, threshold u16 BE, 0, 0, 0, 0]` | quick-kickoff rate threshold (percent, 1..=100) |

Huawei's smart-roam thresholds are SNR (dB), while miniac's policy stores RSSI
(dBm). miniac converts with a fixed -95 dBm noise floor:
`snr = (rssi + 95).clamp(0, 44)` and `margin = rssi - kick_rssi`; the defaults
`rssi = -75` / `kick_rssi = -80` therefore become SNR 20 dB / 15 dB with a 5 dB
margin, matching the firmware's default thresholds. The firmware labels the two
rate thresholds "Smart-roam rate threshold(%)" and "Smart-roam rate
quick-kickoff-threshold(%)"; miniac sends its policy percentage thresholds in
the `u16 BE` field. `period`, `tier` and `mode` have no Huawei smart-roam
mapping and are left at AP defaults. H3C has no rate threshold field and the
rate policy is not sent to it.
