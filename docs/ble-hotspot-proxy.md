# ESP-TTY BLE hotspot proxy (experimental)
 
This branch retains the ESP32-C6 node's provisioning, persistent 64-hex TTY capability, Noise and v22 native carriers. The phone hosts the Wi-Fi uplink and opens a public HTTPS frontend. The ESP is the BLE radio; the browser never requests Web Bluetooth or tries to reach a private hotspot address.

~~~mermaid
flowchart LR
  BLE["Nearby authorized BLE advertisers"] -->|Passive advertisements| ESP["ESP32-C6 / temporary RAM table"]
  ESP -->|Wi-Fi STA| HOT["Phone hotspot / cellular uplink"]
  HOT <-->|Outbound WSS| RELAY["TTY NATS / Nostr / configured carrier"]
  RELAY <-->|Noise-encrypted TTY records| WEB["HTTPS BLE web UI on same phone"]
~~~

The relay does not perform a BLE scan or provide direct device access. A shared provider must be reachable by both endpoints. The frontend races the configured carriers using upstream TTY RacingSocket and NoiseSocket. It selects the first authenticated route and does not send duplicate application requests across routes. Reconnection uses the same capability, but starts a new application session; scans are not resumed. Existing TTY terminal users can also run the BLE commands without a custom frontend.

## Flash and provision

1. Use XIAO ESP32-C6, Arduino-ESP32 3.3.13, ArduinoJson 7.4.3, WebSockets 2.7.2, and NimBLE-Arduino 2.6.0 (new dependency). These are target versions; this branch has not been compiled/flashed on a physical board yet.
2. **Do not use the default 1.25 MiB app partition without testing.** The baseline filesystem-assets build was already near its limit. BLE adds code and RAM. Select a board-appropriate larger app partition (e.g. 3 MB app/no OTA with filesystem) and confirm the final flash utilization and LittleFS partition presence. Back up NVS and LittleFS before changing partition layouts; preserve the seed if keeping an existing key. If the target cannot fit, use a larger-flash board or strip unused GPIO features after benchmarking.
3. Generate with the existing configurator (optional compact CA bundle remains supported):
 
       python3 configure.py providers.production.json /tmp/ble-node

   Open /tmp/ble-node/ble-node.ino in Arduino IDE. Select the correct board and partition scheme, compile and upload. For filesystem-backed builds follow the baseline README asset installer instructions. Do not disable TLS.
4. Turn the phone hotspot on. On iOS enable Maximize Compatibility if association fails; ensure a 2.4 GHz-compatible network on Android. BLE and Wi-Fi share the C6 radio.
5. Use the ESP setup AP/captive portal to save the hotspot's exact SSID and password. Set a **locked room password**; open rooms intentionally cannot scan. Save the profile using the existing onboarding process (or remember it before reconnecting the phone to cellular). If the handset cannot keep its hotspot on while attached to the setup AP, provision with a second device, then enable the handset hotspot. The ESP automatically seeks saved profiles. Do not store hotspot credentials in the repository.
6. Wait for DHCP and relay-ready. Use the preserved 64-hex key from trusted setup or the serial console. Never publish the key. Close the setup AP after successful configuration.
7. Open the BLE web UI on the same phone, or use the compatible deployed TTY terminal. Neither requires a direct phone-to-ESP TCP connection.

## Build the mobile website

The browser uses the upstream TTY transport modules pinned to commit 6264b04a9e3f2dc9d0b1e1d830607a8132efe0cb of robit-man/tty. No CDN dependency at runtime. Build on a development machine with Node.js, npm, Git, and Internet access:

    git clone https://github.com/robit-man/tty.git ../tty
    git -C ../tty checkout 6264b04a9e3f2dc9d0b1e1d830607a8132efe0cb
    (cd ../tty && npm ci)
    TTY_REPO=../tty node ble-web/build.mjs
    node --test ble-web/session.test.mjs

Deploy ble-web/dist/ (index.html and app.js) together on any HTTPS static host. Configure the relay/provider Origin allowlist when applicable. Keep providers.production.json in sync with the firmware (including custom endpoints and the trusted certificate bundle). For a local test on the build machine, localhost is a secure context, but HTTP over the phone's LAN is not. Use HTTPS on the phone; the browser needs WebCrypto X25519 and AES-GCM. No third-party analytics or server-side device database are included. The site is source-only until built/deployed.

## Terminal commands

After unlocking a room on a compatible TTY web client:

| Command | Meaning |
|---|---|
| ble start 30 | Begin a 30-second passive observation session (5-60 seconds). |
| ble status | First page, current count, time remaining, overflow events. |
| ble status 12 | Next page beginning at zero-based offset 12. |
| ble stop | Stop scanning; retain the current results for up to 30 seconds. |
| ble clear | Stop, erase observations and release the session. |

Terminal output is JSON, private to the invoking session, not persisted in chat history. The UI polls status and pages the result automatically. Only one authenticated remote session may own observations at a time. A disconnected peer cannot resume its table. The local captive terminal can't scan.

## Wire extension (v1)

Use the unchanged Noise/TTY envelope and type 0 JSON control records. The browser uses the existing gpio:1 hello and gpio-auth/gpio-ready handshake for structured requests. Legacy terminal clients still use ordinary hello and typed commands. All operations require stage 4, a locked room and an online relay. There is no new relay protocol.

    {"type":"hello","v":1,"user":"ble-web","gpio":1}
    {"type":"ble","v":1,"id":1,"op":"start","seconds":30}
    {"type":"ble","v":1,"id":2,"op":"status","start":0}
    {"type":"ble","v":1,"id":3,"op":"stop"}
    {"type":"ble","v":1,"id":4,"op":"clear"}

Example result (illustrative):

    {"type":"ble-result","v":1,"id":2,"ok":true,"running":true,"scan":2,"remainingMs":18000,"total":1,"capacity":96,"dropped":0,"start":0,"next":0,"rows":[{"id":1,"rssi":-70,"hits":4,"ageMs":350,"services":1,"connectable":true}]}

Request IDs are nonzero uint32; result IDs correlate to the request. Error response includes ok:false and error. A page fits the existing 2,047-byte plaintext JSON payload budget, with at most 12 rows. Scan IDs distinguish generations; 0 means no session. next=0 is end of table. Rows are stable insertion order within a generation. Counts refer to received advertisement callbacks and observed addresses, not unique physical devices. Hits may undercount due to BLE duplicate suppression or coexisting Wi-Fi. Dropped counts over-capacity events, not distinct addresses.

## Limits / privacy

- Passive BLE advertisements only: no pairing, BLE connection, GATT reads/writes, Bluetooth Classic inquiry, packet interception, identity resolution or location tracking. ESP32-C6 supports BLE, not Bluetooth Classic.
- 96 rows in RAM; 160 ms interval, 80 ms scan window, 5-60 s duration; no scan at boot and no rolling background scan. A scan requires explicit action.
- Temporary ordinal IDs, signal strength, packet counts, number of advertised service UUIDs, connectable flag, relative age. Raw addresses, names, service UUID values, payloads, and stable fingerprints never leave the ESP. Address dedup digest is randomized per session and is wiped after use.
- Table cleared on explicit clear, peer loss, relay loss, unlocked configuration, or 30 seconds after scan completion. A vanished browser may take time to be detected by the transport; the scan duration is independently bounded. UI disconnects when hidden. Avoid scanning devices without authorization.
- No flash writes for scan data. Existing baseline provisioning/chat persistence remains unchanged.
- Run only a single scan at a time with the BLE radio in passive mode; heap thresholds may reject scans under load. BLE initialization has an ongoing stack memory cost until reboot; it is lazy and not automatically repeated. The scanner does not guarantee packet reception, airtime or latency.

## Qualification checklist (pending physical testing)

| Case | Expected |
|---|---|
| Compile ESP32-C6 with pinned dependencies | Fits selected partition, LittleFS present |
| Existing NVS identity / saved hotspot | Same TTY key after reboot if seed preserved |
| Phone hotspot, Wi-Fi 2.4 GHz + mobile data | Node registers; same phone can open HTTPS UI |
| No direct access to node via hotspot LAN | Encrypted relay UI still works |
| Disable NATS or configured first carrier while offline | Firmware registers on fallback, browser connects via matching carrier |
| Open room or pre-password BLE request | Denied |
| Known owned lab beacons, 10/30s scan | Rows populate; RSSI varies; no raw addresses or names |
| Saturation, slow transport, many peers | 96-row cap, bounded response, low-heap error, no reboot/watchdog |
| Second authenticated peer | Busy until first owner cleared |
| Disconnect, stop, hide page, relay loss | No new scan; table expiry/clear |
| Reconnect after changing hotspot | Same key, fresh scan; no replay |
| Inspect flash and network | No BLE log; relay sees ciphertext |
 
Record app binary size, minimum free heap, largest free block, RSSI sample rate and reconnect time. Do not call the branch production-ready until these cases pass on hardware and a real iOS/Android hotspot.
