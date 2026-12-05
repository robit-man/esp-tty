# ESP-TTY

**A persistent, encrypted, addressable terminal chat node on a single ESP32-C6.**

ESP-TTY turns a small, Wi-Fi-connected microcontroller into an independently addressable chat server. Configure it once through its own captive Wi-Fi portal, share its 64-character hexadecimal connection key, and connect to it from a compatible TTY interpreter without knowing its IP address, configuring a router, or hosting a public web server on the device.

The ESP32 performs the application logic, authentication, cryptography, peer management and persistent message storage. A lightweight external rendezvous/relay service provides discovery and transports encrypted frames between the participants.

| Firmware | Interpreter | Transport | Storage |
|---|---|---|---|
| ESP32-C6 / Arduino | Standalone HTML + Web Crypto | TLS WebSocket relay + Noise | LittleFS + NVS |

> **Design goal:** the node's identity should survive changes to its physical network, IP address and the location of the frontend. The address is a capability, not a hostname.

## Contents

- [Architecture](#architecture)
- [Firmware and interpreter](#firmware-and-interpreter)
- [Installation and onboarding](#installation-and-onboarding)
- [Identity and discovery specification](#identity-and-discovery-specification)
- [Wire protocol specification](#wire-protocol-specification)
- [Captive portal API](#captive-portal-api)
- [Persistent storage and resource limits](#persistent-storage-and-resource-limits)
- [Security model](#security-model)
- [Troubleshooting](#troubleshooting)
- [Related projects and future directions](#related-projects-and-future-directions)

## Architecture

Traditional embedded web servers expect clients to reach the device's IP address. ESP-TTY reverses the connection direction: the device establishes an outbound WebSocket to a public relay, which associates that connection with a deterministic routing identifier derived from the device's private identity.

Clients independently resolve the node's key, open a connection to the relay, and establish an encrypted session directly with the firmware at the application layer.

```mermaid
flowchart LR
    subgraph A["Private Wi-Fi / NAT"]
        ESP["ESP32-C6<br/>Chat + Noise responder"]
        FS[("LittleFS<br/>History + peers")]
        NVS[("NVS<br/>Identity + config")]
        ESP --- FS
        ESP --- NVS
    end
    subgraph R["Public rendezvous"]
        REG["Host registration"]
        DIR[("Lookup directory")]
        MUX["WebSocket relay"]
        REG --- DIR
        REG --- MUX
    end
    subgraph B["Any HTTPS frontend origin"]
        C1["Browser A"]
        C2["Browser B"]
    end
    ESP <-->|Outbound WSS| REG
    C1 -->|Lookup| DIR
    C2 -->|Lookup| DIR
    C1 <-->|WSS| MUX
    C2 <-->|WSS| MUX
```

The relay multiplexes multiple independent logical peer sessions into the ESP's single host WebSocket. Each peer completes its own Noise handshake. Chat messages are decrypted on the ESP, persisted locally, and encrypted separately for delivery to each authenticated peer.

### What makes it different?

- No stable public IP, dynamic DNS, port forwarding or inbound connection to the ESP is required.
- The same key works after the node moves to another permitted Wi-Fi network.
- The standalone frontend can be published at an arbitrary HTTPS origin and URL prefix, provided the relay permits that origin.
- Users do not configure a relay URL in the frontend or include a hostname in their 64-character key.
- The ESP is the actual chat server, not merely a remote display for a cloud-hosted chat application.
- A relay is still necessary in this implementation. The key alone is not a universal Internet routing mechanism.

### Separation of responsibilities

| Component | Responsibility |
|---|---|
| ESP32-C6 | Provisioning, identity, outbound registration, Noise responder, room password verification, chat, history and peers |
| Interpreter | Key input, lookup, WebSocket initiation, Noise initiator, terminal rendering and sending user input |
| Rendezvous directory | Resolving a derived lookup digest to a routing identifier |
| Relay | Registration and admission, connection multiplexing, binary forwarding |
| Wi-Fi / Internet | IP connectivity for the outbound device and browser connections |

The current implementation uses the TTY/Quick Tunnel rendezvous infrastructure. Its service endpoints are configured in the firmware and interpreter source, independently of the URL where the HTML is hosted. A replacement deployment needs a compatible directory and relay known to both sides; automatic arbitrary-relay discovery is not implemented.

## Firmware and interpreter

This README describes **firmware v12** and **standalone interpreter v3**. The preceding v11 firmware established the working hardware connection; v12 retains the transport and application logic while redesigning the captive setup interface.

Suggested GitHub repository layout:

```text
esp-tty/
├── README.md
├── index.html              # tty-node-interpreter-v3.html
└── tty_node_v12/
    └── tty_node_v12.ino
```

### ESP32 firmware (.ino)

A single Arduino sketch contains the embedded setup HTML/CSS/JS, bounded HTTP parser, captive DNS responder, Wi-Fi provisioning, temporary phone routing, TLS WebSocket client, identity derivation, Noise cryptography, terminal processing and filesystem routines. No separate frontend files need to be uploaded to the ESP's filesystem.

It uses ESP-IDF/Arduino networking, mbedTLS cryptographic primitives and ArduinoJson. Peer objects are allocated on demand rather than preallocated for every possible connection.

### Standalone interpreter (HTML)

The browser implementation is a single self-contained file with a black terminal interface, onboarding modal, nickname/key input, live connection indicators and message input. It uses native browser WebSocket and Web Crypto APIs for SHA-256, HKDF, X25519 and AES-GCM.

The frontend does not need Node.js, a build pipeline, a frontend framework, a same-origin backend, or a fixed hosting path. Serve it over HTTPS, using a current browser that supports Web Crypto X25519. GitHub Pages is suitable when the rendezvous service supports its Origin and CORS configuration.

The interpreter handles the chat subset of TTY; it is not a general SSH client, full terminal emulator, desktop streaming client or file-transfer application.

## Installation and onboarding

### Dependencies

| Dependency | Installation |
|---|---|
| Arduino IDE | Install from [Arduino](https://www.arduino.cc/en/software) |
| ESP32 by Espressif Systems | Boards Manager; Arduino-ESP32 3.3.x (the development context used 3.3.12) |
| WebSockets by Markus Sattler | Library Manager; use a current compatible 2.7.x release with ESP32 certificate-bundle support; provides `WebSocketsClient.h` |
| ArduinoJson | Library Manager, 7.x |
| WiFi, AsyncUDP, Preferences, LittleFS, mbedTLS, ESP-IDF APIs | Bundled with the ESP32 core; do not install desktop equivalents |

1. Put the sketch in a directory with the same basename as its `.ino` file.
2. Select **XIAO_ESP32C6** (or the matching ESP32-C6 board), the correct serial port, and a partition scheme with sufficient application space and a data filesystem partition.
3. Compile and upload. If the application exceeds the default app partition, select a larger application partition compatible with the board's flash and sufficient LittleFS space. Some Arduino partition tables label the filesystem partition `spiffs` even when used with LittleFS.
4. Open the serial monitor at **115200 baud** for diagnostics.
5. Host the interpreter as `index.html` on an HTTPS static host.

> Preserve NVS and LittleFS when upgrading if you want to retain the node's key, configuration and history. A full flash erase can change the key and destroy chat history. Use a deliberate backup/erase procedure when repurposing flash from an old SPIFFS project.

### First boot

1. The node creates or loads its unique identity and starts an **open, passwordless** Wi-Fi AP named `TTY-NODE-<factory MAC in lowercase hex>`.
2. Join that Wi-Fi from a phone or computer. The captive portal should open automatically. If it does not, browse to `http://192.168.4.1/`.
3. Copy/save the 64-character connection key displayed on the portal **before** configuring Wi-Fi.
4. Scan for a network, or enter its SSID manually. Enter the upstream Wi-Fi password if required.
5. Choose an open chat room or a password-protected chat room; the latter requires an 8–64 printable ASCII character password.
6. Connect. The ESP associates with Wi-Fi, obtains an IP, checks Internet reachability, synchronizes time and registers its outbound TLS WebSocket.
7. Once relay registration is acknowledged and configuration is saved, select **Finish**, or allow the setup AP to close automatically after five minutes of successful registration.
8. Return to your usual network, open the interpreter, and enter the key and optional nickname. If the room is protected, enter its password at the terminal prompt.

The captive portal remains local, with no external assets. It has a compact TTY-style onboarding layout, responsive mobile sizing and viewport rules intended to suppress pinch and input-focus zoom (browser/OS accessibility settings may override these rules).

```mermaid
stateDiagram-v2
    [*] --> Setup: No saved Wi-Fi
    [*] --> Join: Existing configuration
    Setup --> Join: Submit credentials
    Join --> Check: Associated + DHCP
    Join --> Setup: Association timeout
    Check --> Online: TLS + registration ACK
    Check --> Assist: Portal authorization needed
    Assist --> Check: Operator authorizes network
    Online --> Check: Relay lost
    Check --> Setup: Recovery timeout
    Online --> Setup: Serial p
```

### Networks with captive login pages

The ESP ordinarily cannot interact with hotel, campus or guest-network terms-of-service pages. The setup UI provides an optional, temporary phone-assisted routing mode for networks that authorize this use.

The ESP joins the upstream Wi-Fi as a station while keeping its setup AP active. **Enable phone routing** enables NAPT and changes the setup AP's DNS behavior, allowing a phone on the AP to use the ESP's upstream connection. Rejoin the AP if necessary to renew its DHCP lease, open the upstream login page in a normal browser (an HTTP page such as `http://neverssl.com/` can trigger a redirect), and personally complete the network's login or acceptance. Then verify the connection.

```mermaid
flowchart LR
    P["Phone browser"] -->|Setup Wi-Fi| E["ESP32-C6<br/>AP + STA + NAPT"]
    E -->|ESP station| G["Upstream guest gateway"]
    G -->|After authorization| I["Internet / TTY relay"]
```

This is not automated acceptance, credential copying, MAC spoofing, or a guarantee that every captive network supports routing. NAPT expires after ten minutes and is stopped when normal onboarding succeeds. Networks requiring unsupported enterprise authentication or restricting ESP devices may not work.

If the upstream subnet overlaps the setup subnet, the portal can relocate to `172.31.250.1`, `10.253.253.1` or `192.168.251.1`. Rejoin the AP and consult serial output for its new IP.

## Identity and discovery specification

### Identity derivation

The public factory MAC is used for device binding, **not as a secret**. On first boot the firmware obtains a 32-byte random seed from ESP hardware randomness and persists it in NVS.

Definitions:

- `HMAC(k, m)`: HMAC-SHA-256, 32 raw output bytes.
- `SHA(m)`: SHA-256, 32 raw output bytes.
- `hex(b)`: lowercase hexadecimal encoding.
- `b64url(b)`: RFC 4648 URL-safe base64 without padding.
- `||`: concatenation; string constants are ASCII bytes.
- `MAC`: the six raw bytes of the factory eFuse base MAC, in returned byte order.

```text
root         = HMAC(seed, "tty-node-hardware-v1:" || MAC)
registration = b64url(HMAC(root, "pointblank-tty-relay-registration-v1"))
psk          = HMAC(root, "pointblank-tty-relay-noise-v1")

key          = hex(psk)                 # User-facing, 64 hex characters
token        = b64url(psk)              # 43 ASCII characters, no padding

address      = hex(SHA(registration))
lookup       = hex(SHA("tty-relay-lookup-v1:" || token))
admission    = hex(SHA("tty-relay-admission-v1:" || token))
```

| Value | Purpose | Visibility |
|---|---|---|
| Factory MAC | Device binding and AP naming | Public |
| Seed | Persistent device secret | ESP NVS |
| Registration | Authorizes the host registration | ESP and relay |
| Key / PSK | Shared connection capability and Noise authentication | ESP and authorized clients |
| Lookup | Rendezvous directory query | Client, ESP and relay |
| Admission | WebSocket admission credential | Client, ESP and relay |
| Address | Actual relay routing ID | Relay, ESP and resolved clients |

The user-facing key is not an asymmetric public key and is not transmitted as part of the lookup URL. It is shared secret material: treat it like a password. Changing Wi-Fi does not alter it. A different ESP or erasing its seed changes the identity.

### Deterministic interoperability test vector

**Synthetic test fixture only. Never provision a real device with this known seed.**

```text
seed         = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
MAC          = 02:00:00:00:00:01

key          = 984a28c3c604f17561039c0e7a287459754d5f70c2162fcbe441cdb75d2cca15
registration = nDLTSeYymapj3WaIlFBB75t-d4H3qiyAqiPi3Kz0OQ8
token        = mEoow8YE8XVhA5wOeih0WXVNX3DCFi_L5EHNt10syhU
address      = e94913cfa0f5f72b492f3459e91aee645f5600a7ea13552b0d9d8caf0776c29a
lookup       = b3aaee04e87d0a0bf8e45a217400365b41d3226e5a2cc31d893303f1b2e6f381
admission    = 60bb907d30186a33a5836ff00afee7dbafa8a8047e8207e743ca13f388797bf7
```

## Wire protocol specification

This is the implemented TTY chat profile, not a new Internet standard. The relay envelope, Noise handshake and encrypted terminal records are distinct protocol layers.

### 1. Host registration

The ESP opens an outbound, certificate-verified TLS WebSocket:

```http
GET /v1/host/{address} HTTP/1.1
Host: tty-relay.pointblankllc.com
Upgrade: websocket
Connection: Upgrade
X-TTY-Registration: {registration}
X-TTY-Lookup: {lookup}
X-TTY-Admission: {admission}
```

The WebSocket library supplies the standard upgrade headers, including the WebSocket key and version, omitted above for clarity. No browser Origin or host WebSocket subprotocol is required in this profile.

A successful HTTP 101 is only transport establishment. The firmware waits for the relay's text registration acknowledgment:

```json
{"type":"ready"}
```

### 2. Client resolution and admission

The interpreter accepts exactly 64 hex characters (case-insensitive), decodes the PSK and derives the lookup/admission digests.

```http
GET /v1/resolve HTTP/1.1
Host: tty.pointblankllc.com
X-TTY-Lookup: {lookup}
```

The successful response body is the 64-character lowercase routing address as text. A lookup entry does not necessarily mean the host is online. Lookup and registration must share the same rendezvous directory.

Next, the browser opens:

```text
wss://tty.pointblankllc.com/v1/terminal/{address}
```

Requested WebSocket subprotocols, in order:

```json
["tty.relay.v1", "<64-character admission digest>"]
```

The relay selects `tty.relay.v1`. It must allow the frontend Origin, support the lookup request's CORS preflight and preserve the WebSocket upgrade and subprotocol negotiation.

### 3. Relay multiplexing

Peer IDs are relay-assigned, 32-character lowercase hexadecimal ASCII strings.

| Direction | WebSocket frame | Contents |
|---|---|---|
| Relay → ESP | Text | `{"type":"open","id":"<peer-id>"}` |
| Relay → ESP | Text | `{"type":"close","id":"<peer-id>"}` |
| ESP → relay | Text | `{"type":"close","id":"<peer-id>"}` |
| ESP ↔ relay | Binary | 32 ASCII bytes of peer ID followed by peer payload |
| Browser ↔ relay | Binary | Peer payload only; no peer-ID prefix |

The relay adds/removes the peer prefix at the host boundary. A WebSocket message corresponds to one complete protocol payload; the firmware does not support fragmented host WebSocket messages.

### 4. Noise handshake

| Parameter | Value |
|---|---|
| Protocol name | `Noise_NNpsk0_25519_AESGCM_SHA256` |
| Prologue | `tty-websocket-v2` |
| PSK | Raw 32 bytes decoded from connection key |
| Key agreement | Ephemeral X25519 |
| Hash / KDF | SHA-256 / HKDF-SHA-256 |
| AEAD | AES-256-GCM, 16-byte authentication tag |

Pattern:

```text
NNpsk0:
  -> psk, e
  <- e, ee
```

Each handshake message consists of exactly 48 bytes: a raw 32-byte ephemeral X25519 public key followed by the 16-byte AES-GCM tag for an empty handshake payload. The relay sees only these handshake bytes (and routing metadata); it does not supply the PSK.

For implementers, the transcript is:

1. Initialize chaining key `ck` and transcript hash `h` to the protocol name zero-padded to 32 bytes. Mix in the ASCII prologue via `SHA(h || prologue)`.
2. Apply Noise MixKeyAndHash to the PSK: HKDF with salt `ck`, empty info and three 32-byte outputs; use output 1 as new `ck`, mix output 2 into `h`.
3. Mix the initiator public key into `h` and `ck` (MixKey uses HKDF with two outputs). Authenticate the empty payload with the derived cipher key, all-zero nonce and `h` as AAD. Mix its tag into `h`.
4. Mix the responder public key into `h` and `ck`. Mix the X25519 shared secret into `ck`; reject an all-zero shared secret. Authenticate the responder's empty payload using the new key, all-zero nonce and current `h`.
5. Split using HKDF with salt `ck`, empty input/info and two 32-byte outputs. Output 1 is initiator TX / responder RX; output 2 is responder TX / initiator RX.

### 5. Encrypted record format

After the handshake, transport data is encrypted with the two independent directional session keys.

```text
Plaintext:
+------------+------------------------------+
| type (1 B) | payload (0..2047 B)          |
+------------+------------------------------+

WebSocket peer payload:
+-----------------------------+-------------+
| AES-GCM ciphertext          | tag (16 B)  |
+-----------------------------+-------------+

Host relay binary message:
+---------------------+---------------------+
| ASCII peer ID (32 B)| encrypted payload   |
+---------------------+---------------------+
```

Each direction starts at sequence 0. The AES-GCM nonce is eight zero bytes followed by the sequence as a four-byte big-endian unsigned integer. Transport AAD is empty; the implicit sequence is not transmitted. Increment on each record, with a new handshake required before sequence `0xffffffff`. Authentication failure closes the affected peer session.

| Type byte | Meaning |
|---|---|
| `0x00` | UTF-8 JSON control message |
| `0x01` | Terminal byte stream |

The firmware accepts a maximum plaintext record of 2,048 bytes including its type marker; encrypted peer records are at most 2,064 bytes, or 2,096 bytes including the host envelope.

### 6. Application session

The first encrypted client record must be a control message:

```json
{"type":"hello","v":1,"user":"guest-1234","cols":80,"rows":24,"resume":false}
```

The node replies:

```json
{"type":"ready","v":1}
```

This is the **encrypted application-level ready** message, distinct from the relay registration acknowledgment. A protected room still requires its password at the subsequent terminal prompt.

| Control | Behavior |
|---|---|
| `hello` | Required protocol version 1; nickname sanitized to 24 ASCII alphanumeric, underscore or hyphen characters |
| `ready` | Node confirms application transport is ready |
| `ping` | Node responds with `{"type":"pong","in":N}`, where N is received terminal bytes |
| `resize` | Accepted, ignored by the chat server |
| `bye` | Close the peer session |
| `error` | Invalid version/unsupported operation; node closes the session |

Terminal messages use printable ASCII, with CR or LF submitting a line. Backspace, delete and Ctrl-C support editing/cancellation. Room passwords travel inside encrypted terminal data and are not echoed by the node.

```mermaid
sequenceDiagram
    participant E as ESP32-C6
    participant R as Directory / relay
    participant B as Browser
    E->>R: Outbound WSS + registration headers
    R-->>E: ready
    B->>R: Resolve lookup digest
    R-->>B: Routing address
    B->>R: Terminal WSS + admission
    R->>E: open(peer ID)
    B->>R: Noise message 1 (48 B)
    R->>E: Peer ID + message 1
    E->>R: Peer ID + Noise message 2 (48 B)
    R->>B: Message 2
    B->>E: Encrypted hello via relay
    E->>B: Encrypted ready via relay
    opt Protected room
        E->>B: Encrypted password prompt
        B->>E: Encrypted password
    end
    E->>B: Encrypted history + live prompt
    B->>E: Encrypted chat line
    Note over E: Persist before broadcasting
    E->>B: Encrypted chat output
```

### Chat commands

| Command | Action |
|---|---|
| `/history` | Replay the most recent stored records |
| `/who` | List authenticated room members currently connected |
| `/quit` | Disconnect this peer |
| Other printable ASCII | Publish a chat message, subject to limits |

No operating-system shell, arbitrary remote code execution, desktop protocol, file transfer or SSH session is exposed by this firmware.

## Captive portal API

All setup endpoints belong to the local setup AP; they are not part of the public TTY relay protocol.

| Method | Path | Function |
|---|---|---|
| GET | `/` | Embedded captive onboarding page |
| GET | `/info` | Node key, CSRF token, connection status and network scan results |
| POST | `/save` | Stage Wi-Fi configuration and room access settings |
| POST | `/scan` | Request Wi-Fi scan when not joining/online |
| POST | `/nat` | Request temporary phone routing |
| POST | `/stop` | Stop phone routing |
| POST | `/verify` | Recheck Internet/relay connectivity |
| POST | `/finish` | Close setup AP after successful registration and configuration save |

Mutating endpoints accept URL-encoded form data with the current `csrf` token. For `/save`, fields are `ssid`, `wifi`, `mode` (open, locked or keep) and `room` (the new room password when locked). SSID is 1–32 bytes; Wi-Fi password is empty for an open upstream network, 8–63 bytes for a normal passphrase or 64 hexadecimal characters. A successful POST typically returns HTTP 202 because work runs asynchronously in the main loop. Validation and state errors use 400, 403 or 409; an internal password-derivation failure returns 500.

The status endpoint exposes separate Wi-Fi association, IP, Internet probe, time synchronization, relay state/detail and configuration state. The node uses an AP-bound wildcard DNS responder for captive discovery (IPv4 address answers, no recursive DNS) and redirects unrecognized local HTTP requests back to the portal while phone routing is off. The setup API checks the local AP interface and host, and requires a random 128-bit CSRF token for POST requests. An HTTP 204 probe response is only a reachability hint; a registration acknowledgment is the authoritative success condition.

## Persistent storage and resource limits

The ESP is designed for constrained flash and RAM, with bounded records and dynamic peers. Actual usable capacity depends on the board, core, partition table, TLS memory and relay limits.

| Item | Representation |
|---|---|
| Identity seed | 32-byte NVS value, namespace `tty-node` |
| Wi-Fi / room configuration | NVS configuration structure; room password verifier and salt |
| `/chat.log` | Current append-only LittleFS log |
| `/chat.old` | Previous rotated log |
| `/peers.json` | Snapshot of authenticated members (session ID, name, joined time) |
| Session cipher keys | RAM only |

Each chat record is 256 bytes: a 4-byte FNV-1a checksum, 2-byte text length and 250-byte zero-padded text field. The current and previous logs hold up to 256 records each, giving a maximum of 512 records (128 KiB of logical record bytes, plus filesystem metadata and other files). Torn/invalid records are skipped when replaying. Each new message is persisted before distribution; a storage write failure prevents publication.

The filesystem is mounted with format-on-mount-failure enabled only when creating a fresh identity; a failed mount on an existing identity does not silently erase the log. The roster is coalesced to avoid writes on every change and reset at boot. It is a snapshot, **not** a durable identity directory or resumable session database.

| Limit | Firmware setting |
|---|---|
| Logical peer slots | 32, subject to heap and relay limits |
| Setup AP stations | 2 |
| Message body | 205 printable ASCII bytes |
| Nickname | 24 allowed characters |
| History replay | Up to 32 recent records |
| Chat posting interval | At least 600 ms per peer |
| Peer admission heap reserve | 48 KiB plus peer object; largest free block at least 16 KiB |
| Password derivation | PBKDF2-HMAC-SHA-256, 100,000 iterations, random 16-byte salt, 32-byte verifier |
| Failed password attempts | 3 per peer; global attempt throttle of 1.5 seconds |
| Pending session timeout | 90 seconds |
| Wi-Fi association / relay recovery timeout | 45 / 60 seconds |
| Registration ACK timeout | 15 seconds |
| Roster write interval | At least 5 seconds |
| Firmware / standalone HTML source | ~68.4 kB / ~31.8 kB (source text, not compiled flash usage) |

Thirty-two slots are a compile-time upper bound, not a benchmark or guaranteed simultaneous user count. The actual relay may impose a much lower cap. Source sizes likewise do not predict compiled binary size.

## Security model

**Trust boundary:** the browser and ESP are the encrypted-session endpoints. The relay is infrastructure for registration, discovery and forwarding. TLS protects each network connection to the relay; Noise protects the terminal payload across that relay.

- The 64-hex key is a high-entropy shared capability, rather than a public address that can safely be published. A leaked key permits relay and Noise authentication attempts; room protection is a separate application-level check.
- Distinct derivations separate host registration from client admission. Obtaining a client key does not reveal the host registration secret.
- Noise uses fresh ephemeral X25519 keys and separate send/receive keys. The shared PSK does not establish unique asymmetric device or user identities; key holders can authenticate as Noise participants.
- The ESP decrypts messages to implement the room. Other admitted users receive messages from the ESP; this is not peer-to-peer sender-only encryption or a zero-knowledge server.
- The relay can observe connection timing, routing information, frame sizes and admission credentials, and can deny or interrupt service.
- The firmware validates the relay's TLS certificate using the ESP certificate bundle; a valid system clock is needed.
- The open setup AP and local HTTP portal are intentionally convenient, not a secure management network. Anyone within range while setup is active may attempt to view the key or configuration traffic. The CSRF token and interface checks are not a substitute for access authentication or encryption. Provision in a trusted physical environment and close setup promptly.
- Chat history and persisted Wi-Fi settings are not application-level encrypted at rest. Use suitable ESP flash encryption, secure boot and device protections if your deployment requires them.
- The implementation is not formally audited and has no per-user account system, key revocation, guaranteed service availability or delivery guarantee for arbitrary network failures.

## Troubleshooting

| Symptom | Check |
|---|---|
| `WebSocketsClient.h: No such file or directory` | Install WebSockets by Markus Sattler; resolve duplicate/obsolete installations |
| Sketch exceeds app partition | Select a suitable larger app partition retaining enough LittleFS space |
| Setup Wi-Fi visible but portal does not open | Open local AP IP manually; disable interfering VPN/cellular fallback if needed; check serial |
| Associated / DHCP OK, HTTP 204, still connecting | Wi-Fi succeeded. Investigate clock, TLS, DNS, WebSocket registration and relay availability |
| TCP/TLS error -9984 | mbedTLS certificate verification failure; check installed core/library, certificate bundle, hostname and clock; do not disable verification |
| Lookup succeeds but WebSocket fails | Directory mapping may be stale; check exact node registration, admission, Origin policy and reverse-proxy upgrade support |
| Noise handshake fails | Wrong key, incompatible handshake implementation or incorrect relay binary forwarding |
| Connected, but asks for password | Expected for a protected room |
| Chat storage write failed | Check LittleFS mount, partition size and available flash space |
| Key changed after reflash | NVS erased, different board, or migration from an older identity scheme |

Serial commands at 115200 baud:

- `s` — print status.
- `p` — reopen the open setup portal.
- `k` — print the private connection key; avoid exposing the output publicly.

**Validation status:** the v11 connection was reported working on physical hardware. The v12 captive interface was exercised with mocked setup responses; its full Arduino build, device behavior and real-world peer capacity have not been independently revalidated here.

## Related projects and future directions

ESP-TTY builds on the protocol and onboarding ideas in:

- [robit-man/tty](https://github.com/robit-man/tty) — browser interpreter and TTY protocol.
- [robit-man/quick-tunnel](https://github.com/robit-man/quick-tunnel) — outbound tunnel host and rendezvous architecture.
- [robit-man/esp-captive-chat](https://github.com/robit-man/esp-captive-chat) — ESP captive onboarding inspiration.
- [Noise Protocol Framework](https://noiseprotocol.org/noise.html) — handshake specification.

The architectural primitive is a network-independent capability mapped to a live outbound connection. The node can move between networks and keep its identity; the interpreter can move between HTTPS hosting origins and retain the same operation.

A future compatible system could extend this primitive with independently hosted or replicated rendezvous directories, signed relay discovery descriptors, additional transport adapters, direct negotiated paths, node services other than chat, stronger onboarding and encrypted storage. Those are design directions, not features implemented by the current sketch.

The existing 64-character key carries entropy, not the location of a relay. For completely arbitrary rendezvous hosting without preconfigured endpoints, a shared bootstrap/discovery mechanism is still necessary.

---

**One device. One stable connection capability. One outbound tunnel. A locally persistent application.**
