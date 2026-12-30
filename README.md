# ESP-TTY

**A persistent, encrypted, addressable terminal chat node on a single ESP32-C6.**

ESP-TTY turns a small, Wi-Fi-connected microcontroller into an independently addressable chat server. Save up to eight Wi-Fi networks through its own captive portal, share its 64-character hexadecimal connection key, and connect to it from the existing TTY interpreter without knowing its IP address, configuring a router, or hosting a public web server on the device.

The ESP32 performs the application logic, authentication, cryptography, peer management and persistent message storage. A lightweight external rendezvous/relay service provides discovery and transports encrypted frames between the participants.

| Firmware | Interpreter | Transport | Storage |
|---|---|---|---|
| ESP32-C6 / Arduino | [TTY browser client](https://robit-man.github.io/tty/) | TLS WebSocket relay + Noise | LittleFS + NVS |

**Connect to your node:** use a TTY frontend built with the same provider registry as the firmware. For native v22 routes, use the current [TTY frontend](https://github.com/robit-man/tty) built with the same registry.

> **Design goal:** the node's identity should survive changes to its physical network, IP address and the location of the frontend. The address is a capability, not a hostname.

## Contents

- [Architecture](#architecture)
- [Firmware and interpreter](#firmware-and-interpreter)
- [GPIO console and peripheral buses](#gpio-console)
- [Arduino library specification](docs/arduino-library.md)
- [Installation and onboarding](#installation-and-onboarding)
- [Multiple saved Wi-Fi networks](#multiple-saved-wi-fi-networks)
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
    subgraph B["TTY browser client"]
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
- The node automatically selects a known Wi-Fi network when it moves between home, work, travel routers or phone hotspots.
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

The diagrams above describe the legacy TTY/Quick Tunnel route. Firmware v22 can also use native MQTT, NATS, and Nostr brokers. STOMP, Centrifugo, and HTTPS polling are available when enabled in the sketch and configured with compatible providers. Both stock sketches use the [independent registry](providers.production.json), synchronized to the checked-in native routes of [TTY](https://github.com/robit-man/tty/blob/main/index.html) and [Quick Tunnel](https://github.com/robit-man/quick-tunnel/blob/main/src/signaling-defaults.json). No managed Pointblank relay is required or selected by default; a hosted frontend that overrides its registry must still include these endpoints.

| Native carrier | Stock endpoints |
|---|---|
| MQTT | `wss://broker.emqx.io:8084/mqtt`, `wss://broker.hivemq.com:8884/mqtt` |
| NATS | `wss://demo.nats.io:8443` |
| Nostr | `wss://relay.nostr.net/`, `wss://relay.ditto.pub/` |

Public brokers are best-effort, may change policies and can block anonymous or embedded clients. They must be reachable from both the ESP and the browser. The ESP retains one authenticated broker session at a time to limit TLS memory usage; it rotates through the configured carriers after failures and remembers a successful route. Use the serial `r` command to force the next carrier if the remote client's network cannot reach the currently selected one. A carrier switch closes remote sessions, not local configuration or identity. For private deployments, supply multiple mutually reachable, operator-approved brokers in the shared registry instead.

## Firmware and interpreter

Both sketches use the v22 transport, captive terminal, GPIO console, and persisted Wi-Fi profiles and relay identity.

| Sketch | Board | When to use it |
|---|---|---|
| [`node.ino`](node.ino) | XIAO ESP32-C6 or another supported ESP32 board | TTY, GPIO, and the board's serial bridge |
| [`peripheral.ino`](peripheral.ino) | XIAO ESP32-S3 or ESP32-S3 with a native USB data port | TTY and GPIO plus USB serial, keyboard and mouse, mass storage, and USB audio |

Put each sketch in its own matching Arduino folder, such as `node/node.ino` or `peripheral/peripheral.ino`. Each file contains the full firmware and can be uploaded on its own.

### ESP32 firmware (.ino)

A single Arduino sketch contains the compressed setup HTML/CSS/JS, bounded HTTP parser, captive DNS responder, Wi-Fi provisioning, temporary phone routing, TLS WebSocket client, identity derivation, Noise cryptography, terminal processing and filesystem routines. Edit `portal.html` and run `python3 embed_portal.py` when changing the setup page. The node expands it only while serving setup. Upload only the sketch.

It uses ESP-IDF/Arduino networking, mbedTLS cryptographic primitives and ArduinoJson. Peer objects are allocated on demand rather than preallocated for every possible connection.

### Existing TTY interpreter

Open your configured TTY frontend in a current browser and enter the node's private 64-character hex key. You can enter a nickname or leave the username field blank to join as `guest`. If the node has room access protection, respond to its terminal password prompt.

The v22 native broker routes use [TTY's transport registry](https://github.com/robit-man/tty/blob/main/docs/decentralized-transport.md) with a provider shared by the browser and firmware. The legacy interpreter uses the TTY rendezvous service when the firmware is configured for that route. The firmware implements the chat subset of TTY.

Use the same operator-approved registry JSON for TTY and the ESP build. Generate a separate sketch directory with:

```sh
python3 configure.py registry.json /tmp/tty-node
python3 configure.py registry.json /tmp/tty-peripheral --peripheral
```

Open the generated `/tmp/tty-node/tty-node.ino` or `/tmp/tty-peripheral/tty-peripheral.ino`. The stock registry is deliberately limited to the native routes in use by both upstream projects; the additional adapters are compiled in only for explicitly configured compatible providers, rather than inventing new public endpoints or adding unused code to constrained flash. STOMP, Centrifugo and HTTPS polling are enabled when their routes are configured. SSE uses HTTPS polling on the ESP side. WebRTC signaling and Pkarr discovery use a gateway. The generated ESP firmware uses only the registry's `routes` list. List each approved fallback there, including any optional WebSocket relay as a `relay` route. The shared registry's `legacyRelay` flag controls other clients and does not add a provider to the firmware.

### Smaller TLS trust store

For a deployment with a fixed set of providers, generate a smaller `x509_crt_bundle` with the [ESP-IDF 5.5.5 bundle tool](https://github.com/espressif/esp-idf/blob/v5.5.5/components/mbedtls/esp_crt_bundle/gen_crt_bundle.py) and the PEM files for every configured provider's trusted root, including any legacy fallback. Build with the generated sketch as usual.

```sh
python3 /path/to/gen_crt_bundle.py --input /path/to/roots.pem
python3 configure.py providers.json /tmp/tty-node --ca-bundle ./x509_crt_bundle
```

The stock sketch embeds the 43 common roots generated from the ESP-IDF v5.5.1 certificate list and its common-root filter. TLS verifies the certificate chain, hostname, and validity dates. For other providers, use `--ca-bundle` with appropriate roots or `--sdk-ca-bundle` with a larger app partition. Include planned replacement roots before a provider rotates its chain. No filesystem image is needed. The node derives its persistent capability from a 32-byte seed in NVS. [ESP-IDF certificate bundles](https://docs.espressif.com/projects/esp-idf/en/v5.5.1/esp32c6/api-reference/protocols/esp_crt_bundle.html)

## GPIO console

Connect in TTY with the node's existing relay key. Use `clear` to clear the terminal, `help` for commands and the board map, and `/history` to display saved chat. Left and Right move within the input line, and Up and Down recall the last eight commands in the current connection. Long drafts scroll horizontally as you edit them. Text outside the commands is sent to chat. GPIO commands and their replies stay in your session.

| Command | Action |
| --- | --- |
| `pinmap` | Show the selected Arduino board, chip model, and ASCII pin map |
| `pinmap --live` | Show the same map with changing pin modes, values and waveforms |
| `gpio list` | Show all available pads, modes, readings and labels |
| `gpio watch [ms]` | Open a live ASCII table, sampled every 750 ms by default. Press Q, Enter or Ctrl-C to leave |
| `gpio read PIN` | Read one pin |
| `gpio mode PIN MODE [LEVEL]` | Configure `off`, `in`, `pullup`, `pulldown`, `out`, `open-drain`, `analog`, or `pwm` |
| `gpio write PIN LEVEL` | Set digital level 0 or 1, or set PWM duty or waveform peak from 0 to 255. In open-drain mode, 1 releases the line |
| `gpio osc PIN WAVE HZ [LEVEL]` | Apply a `square`, `sine`, `triangle`, or `saw` waveform and frequency |
| `gpio label PIN [TEXT]` | Set a label of up to 16 printable ASCII characters. Omit the text to clear it |
| `gpio profile list` | List saved profiles and the selected boot profile |
| `gpio profile save NAME` | Store the current pin modes, output levels, waveforms, frequencies and labels in flash |
| `gpio profile use NAME` | Apply a saved profile immediately |
| `gpio profile boot NAME` | Apply this profile on future boots. Use `off` to disable auto-apply |
| `gpio profile delete NAME` | Delete a saved profile |
| `gpio reset` | Close the GPIO buses, release the live pins, and clear their labels while keeping saved profiles |
| `sync listen SRC>DST [SRC>DST ...] [--delay MS] [--private] [--password PASS]` | Mirror observed source pin levels to local GPIO outputs |
| `sync control ADDRESS [once] [--password PASS]` | Capture the requested source pins and stream them to the listener, or copy their instantaneous values |
| `sync remember` / `sync status` / `sync stop` | Save the live role for reboot recovery, show link and clock status, or stop and clear recovery |

The Arduino board selection determines the pin map. ESP-TTY displays it alongside the detected chip model. XIAO ESP32-C3, C6, and S3 show the physical header with USB at the top. ESP32, ESP32-C3, C6, S2, and S3 Dev Module targets show a logical map of chip GPIO numbers because header layouts vary. Use a board pad name or a chip GPIO number from the map. ADC1-capable pins support raw 12-bit readings. USB, flash, RF, boot, and other board-reserved signals stay under board control. These are 3.3 V pins. [XIAO ESP32-C6 pinout](https://wiki.seeedstudio.com/xiao_esp32c6_getting_started/) · [ESP32 GPIO capabilities](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/peripherals/gpio.html)

For another ESP32 board, generate a logical map from the selected Arduino core's local variant folder. The generator resolves defined pin aliases and the compiler checks those GPIO values against the actual selected variant.

```sh
python3 configure.py providers.production.json /tmp/tty-board \
  --board-variant /path/to/esp32/variants/your_board
```

For a physical drawing, also pass `--board-layout board.json`. Supply the connector rows from the board maker's pinout or schematic, for example `{"top":"USB-C","left":["D0","D1"],"right":["5V","GND"],"extras":["LED"]}`. The Arduino header provides aliases and GPIO numbers. The layout supplies their placement and power labels. The firmware marks discovered pins outside its existing GPIO command map as view-only.

`gpio mode LED pwm 128` sets a 1 kHz square wave with about 50% high duty. Frequencies can be entered to 0.001 Hz, such as `gpio osc LED square 1234.567 128`. A higher level spends more time with an active-low LED off.

Square waves use the LEDC clock and fractional divider. The maximum at a given duty resolution is `clock / 2^bits`. The firmware selects eight duty bits where possible and reduces resolution for higher rates. On the 80 MHz ESP32-C6 that gives 312.5 kHz at eight bits and 40 MHz at one bit. The terminal reports the frequency calculated from the active divider and the selected duty resolution. Rates below the LEDC divider's range use software-timed edges. [ESP32-C6 LEDC](https://docs.espressif.com/projects/esp-idf/en/latest/esp32c6/api-reference/peripherals/ledc.html)

`gpio osc D1 sine 1250.125 200` sets a shaped PWM envelope with peak level 200. Sine, triangle, and saw use the fastest eight-bit carrier and adapt from 256 down to four samples per cycle as the requested frequency rises. Their limit is the lower of the carrier rate and the CPU-scaled timer update estimate, divided by four. At 160 MHz the C6's nominal limit is 3,333.333 Hz. Wi-Fi and flash operations can delay software updates. Use a low-pass filter to recover the envelope. Concurrent PWM outputs depend on the chip's channels and timers. [ESP Timer timing limits](https://docs.espressif.com/projects/esp-idf/en/latest/esp32c6/api-reference/system/esp_timer.html)

The watch view updates when readings or pin configuration change. Use another terminal or MCP client to make changes while the watch is open. Profiles persist in NVS, with four slots per node. Save explicitly to persist an edit. The default boot leaves GPIOs released.

### GPIO sync between boards

On the receiver, run `sync listen D1>D4`. On the source ESP, run `sync control ADDRESS` with the receiver's usual 64-character TTY address. The receiver drives D4 from the **actual logic level** on the source's D1, including pulses from an external device and pulses the source ESP generates itself. Use up to four source-to-destination mappings. The original `SRC:DST` spelling also mirrors the physical signal. For a bench test, arm `sync listen LED>LED` and run `gpio osc LED square 4 128` on the source. The destination pin is a digital output with the source pulse train.

`--private` prints a separate sync address. The listener uses its room password by default if one is configured. To use a dedicated sync password, pass `--password PASS` to both commands. Quote passwords with spaces. Both boards need the same sync protocol version.

Edge records carry source timestamps and sequence numbers. The receiver orders the records and drives the destination from a hardware timer. Direct UDP is discovered on the local network, and the same authenticated stream goes over ready MQTT, NATS, and Nostr routes in parallel. The receiver uses a timestamped round trip to estimate the difference between the boards' clocks. It sizes the replay buffer from observed capture-to-arrival delay, jitter, and round-trip time, and adjusts it as conditions change. Until a round-trip estimate is available, the receiver buffers from first arrival for 35 ms on LAN, 120 ms for batched mesh PWM, or 800 ms on public relays. Use `--delay MS` to set a fixed buffer from 2 to 3000 ms.

`sync status` reports round-trip time, estimated clock uncertainty, estimated capture-to-replay delay, capture and replay counts, and maximum replay timer lateness. Different outbound and return delays limit clock accuracy. Measure the two physical pads with a logic analyzer for pulse-width error and source-to-output delay. Streaming capacity depends on edge rate, queue depth, and available paths. For an unpredictable signal requiring less than 1 ms of source-to-output delay, use a direct signal connection. Public relays have no such latency bound.

For a shaped PWM test, run `gpio osc LED sine 2` on the source with `sync listen LED>LED` on the receiver. Sync samples the actual GPIO pad to measure PWM period and duty, then schedules the measured duty on a hardware PWM output. The sampler targets stable carriers from 20 to 500 kHz, with up to 200 measurements per second on LAN or 50 over relays shared across the mappings. Narrow pulses can fall below the capture resolution. The receiver has its own carrier phase. `sync status` reports the carrier and PWM sample counts.

#### Shared playback deadlines

Use this mode to make two outputs mirror the same pin at the same scheduled time. It supports one logic or PWM mapping between two nodes. Both sketches need the shared-deadline feature.

On the receiving ESP, run `sync listen D0>LED --mesh --aligned`. On the controller, run `gpio osc D0 sine 2`, then `sync control ADDRESS --mesh --mirror LED` with the receiver's TTY address. `D0` supplies the measured signal. Both LEDs replay that signal after the negotiated lead. You can also drive D0 from a compatible external source.

The listener measures round-trip timing before playback and offers a lead based on recent link measurements, with a 400 ms automatic minimum. The controller uses its monotonic clock to assign deadlines to the captured samples and schedules those same deadlines for its own LED. The listener translates each deadline into its clock using four-timestamp measurements and gradual clock corrections. The lead stays fixed for the session. `--delay MS` on the listener can set a fixed lead from 100 to 2500 ms. `sync status` reports the lead, round-trip time and local timer lateness. Compare both output pads to measure their relative skew. [RFC 5905 timestamp exchange](https://datatracker.ietf.org/doc/html/rfc5905#section-8) · [RFC 7273 reference clocks](https://datatracker.ietf.org/doc/html/rfc7273#section-4.1)

Two XIAO ESP32-C6 boards negotiated a 400 ms lead over the mesh and replayed about 3,000 samples each over one minute with zero misses or capture drops and both TTY sessions closed. Two comparisons of the hardware PWM duty waveform estimated relative phase differences of 3.5 ms and 1.3 ms. The register reads took up to 2 ms each.

Add `--fast` to both commands for a faster stream from one hardware PWM source. This setting requires mesh-only shared-deadline playback. It targets 1,600 measured duty samples per second and batches them with their timing. For a 200 Hz sine, use `gpio osc D1 sine 200` on the controller and `sync listen D1>LED --mesh --aligned --fast` on the receiver. Finish with `sync control ADDRESS --mesh --mirror LED --fast`. Actual capture rate and output fidelity depend on the radio path and board load.

#### Analog voltage

Connect an MCP4725 DAC to the receiving ESP's enabled I²C bus and arm a mapping such as `sync listen D0~0x60 --dac-mv 3300`. The number after `~` is the DAC's I²C address. Set `--dac-mv` to the actual DAC supply voltage in millivolts. Use an ADC-capable input on the source. The source samples calibrated millivolts at a nominal 1 kHz over LAN or 250 Hz over relays, and the remote voltage appears at the DAC output. Wire the DAC for ESP-compatible I²C levels. The bus is reserved for sync while the analog mapping is armed. A session can combine one analog mapping with digital mappings. Analog bandwidth, voltage range, and timing depend on the ADC, DAC, and link. DAC updates are volatile and the previous DAC setting is restored when the live session ends.

Boards keep the live pairing after TTY closes. After 4.5 seconds without a valid update the receiver restores its previous settings and waits for reconnection. `sync control ADDRESS once` copies the initial observed levels or voltage and leaves the result applied.

#### Reboot recovery

Run `sync remember` on both ESPs once the controller has a live mapping. Each saves its role, pin mappings, and transport settings. The controller also saves the capture pins’ mode, output level, and oscillator settings, including later GPIO changes. Recovery stores the peer capability and any explicitly configured controller sync password in local NVS. A reboot re-arms the saved role and builds a fresh authenticated link and playback schedule. Oscillators recover their settings and display a newly timed cycle. `sync stop` clears the saved role locally and on the authenticated peer when it receives the stop.

Background peer-roster snapshots and last-carrier saves wait for capture and playback to go idle. A flash erase can delay the hardware timer interrupt during a live stream. [ESP-IDF GPTimer cache safety](https://docs.espressif.com/projects/esp-idf/en/v5.5.3/esp32c6/api-reference/peripherals/gptimer.html#cache-safety)

### Bluetooth LE

The TTY terminal can operate a nearby BLE device through the ESP's NimBLE radio. Start with `ble scan`, then `ble connect SCAN_ID`. Run `ble services` to list service UUIDs and `ble services UUID` to list their characteristics. Use `ble read SERVICE CHAR`, `ble write SERVICE CHAR HEX`, or `ble subscribe SERVICE CHAR` followed by `ble poll` to read queued notifications. `ble pair` requests link security when the device requires it. `ble status` and `ble disconnect` report or end the connection.

BLE commands run on a worker task so the TTY loop can continue. The manual BLE console uses one connection and an eight-notification queue. The BLE-enabled XIAO ESP32-C6 build requires a larger app partition such as **No OTA**. Compile with `TTY_BLE=0` to omit BLE on flash-constrained deployments.

### Wi-Fi and Bluetooth mesh

Run `mesh create` on one ESP and `mesh join INVITATION` on the other ESPs. The invitation is a shared secret for the mesh. Share it with devices you trust to join and forward traffic. Membership is saved across restarts. Use `mesh invite` to retrieve the invitation or `mesh leave` to remove the saved membership. Each board has a separate mesh ID, shown in `mesh status`.

Enrolled boards broadcast authenticated discovery messages over Wi-Fi LAN and automatically establish BLE connections with nearby enrolled boards. They send directly to discovered LAN neighbors and continue serving existing BLE links during mesh discovery. Peers maintain their neighbor state locally and reconnect when a link disappears. An enrolled node forwards traffic across LAN and BLE even while it has no active terminal or GPIO mapping. Packets have a four-hop budget and a per-origin sequence window to suppress copies. `mesh status` shows direct and routed peers, link counters, relay activity, and delivery acknowledgments.

These neighbor rules follow the cellular-automata approach of making local decisions from observed peer state. NKN applies that idea at Internet scale with a Chord-style address ring, where nodes know a limited set of neighbors and forward toward the destination ID. ESP-TTY uses bounded forwarding on nearby links and parallel broker rendezvous between networks. An Internet-scale overlay would need bounded neighbor tables, address-based forwarding, and separate clock measurements at the endpoints. Clock offset and path delay are measured quantities even when the overlay can find another route. [NKN distributed data transmission](https://docs.nkn.org/docs/distributed-data-transmission-network) · [RFC 5905 clock filter](https://datatracker.ietf.org/doc/html/rfc5905#section-10)

Use `mesh send MESH_ID HEX` to send up to 64 bytes and `mesh receive` to read queued data. Data is encrypted using the mesh secret. The receiver acknowledges accepted messages and the sender retries unacknowledged messages across available paths. For a peer reachable directly by both Wi-Fi and BLE, successive messages alternate their first transmission between the two paths. `mesh paths auto` enables both paths, and `mesh paths lan` or `mesh paths ble` isolates a path for testing. The path preference resets at boot. ESP32-C6 shares radio airtime between Wi-Fi and BLE, so throughput depends on traffic and radio conditions. [Espressif RF coexistence guide](https://docs.espressif.com/projects/esp-idf/en/latest/esp32c6/api-guides/coexist.html)

GPIO sync automatically uses the mesh alongside its other configured paths. To isolate it to the mesh, use `sync listen LED>LED --mesh` and `sync control TTY_ADDRESS --mesh`. The control address is the receiver's usual TTY or private sync address. Mesh relays forward the authenticated GPIO stream, and the receiving ESP measures round-trip timing and replays the measured pin state. Nearby mesh PWM batches repeat recent samples so the receiver can fill a brief gap before its playback deadline. The USB console's `s` command reports uptime, reset reason, mesh receive counters, and GPIO playback timing.

The two XIAO ESP32-C6 bench boards rejoined saved Wi-Fi networks and authenticated over qtty after flashing. They passed LAN-to-BLE forwarding with a receipt in the reverse direction. With both terminals closed, the 2 Hz LED bench replayed 11,993 samples across both directions in runs covering automatic mesh, BLE alone, and default paths during a TTY carrier change. The runs recorded zero missed samples and zero ESP restarts. All 244 sampled source and replay records compared after the carrier change had matching PWM period and duty. Local playback deadlines were met within 74 µs, with estimated capture-to-replay buffering of 143 to 807 ms across the runs.

### RF controls

`rf wifi status` reads back the active Wi-Fi mode, channel, bandwidth, protocol mask, transmit power limit, power-saving mode, and country. Use `rf wifi power DBM`, `rf wifi ps off|min|max`, `rf wifi bandwidth 20|40`, or `rf wifi protocol b|bg|bgn|bgnax` to request a runtime driver setting. Options depend on the ESP and the current association. `rf wifi channel N` configures an idle radio when the SDK permits it. `rf ble COMMAND` exposes the same BLE scan, connection, and GATT operations as `ble COMMAND`.

On the captive portal, open the pin drawer to see live readings and a trace beside each value. Each reading adds one horizontal pixel. Tap a pin to edit its label, mode, output level, or oscillator and see its recent history. The **Buses** and **Profiles** controls open the same I²C, SPI, UART, USB CDC and saved-profile operations available from the terminal. The XIAO ESP32-C6 delivered about 11 samples per second over its setup hotspot in both Chromium and iPhone-emulated WebKit.

### Peripheral buses

Use the board pad names shown by `pinmap`. Start a bus on released pins, then exchange hexadecimal byte pairs. The bus owns its pins until `off` or `gpio reset`. `gpio i2c status`, `gpio spi status`, and `gpio uart status` show current assignments. Bus settings are live and start off on boot.

| Task | Example |
| --- | --- |
| Start and scan I²C | `gpio i2c on D4 D5`, then `gpio i2c scan` |
| Read two bytes from I²C address 0x48 | `gpio i2c read 0x48 2` |
| Write register 0x01 followed by 0x80 | `gpio i2c write 0x48 0180` |
| Select register 0x00 and read two bytes with a repeated start | `gpio i2c xfer 0x48 00 2` |
| Start SPI in mode 0 and exchange bytes | `gpio spi on D4 D5 D6 D7 1000000 0`, then `gpio spi xfer 9f000000` |
| Start UART, send bytes, and read what's available | `gpio uart on D6 D7 115200`, then `gpio uart write 48690d0a` and `gpio uart read 32` |

The examples reuse pads. Turn the previous bus off before trying another example. I²C uses seven-bit addresses from 0x08 to 0x77, requires SDA and SCL pull-ups to 3.3 V, and supports single-controller operation and clock stretching. It uses software timing with a nominal 10–100 kHz setting and a 100 kHz default. Actual clock timing depends on GPIO overhead and system scheduling. SPI uses MSB-first, modes 0–3, an active-low chip select, and a 1 kHz–10 MHz configured clock. UART uses 8N1 on UART1 at 1,200–2,000,000 baud.

Each transfer takes up to 64 bytes in either direction. SPI reception is the same length as transmission. UART and USB reads return up to the requested count immediately. Check `written` and retry any unsent suffix when ready. UART uses the hardware FIFO and reports `overrun:true` if bytes overflow it. It suits exchanges that fit the FIFO or sources paced by their application protocol.

### USB CDC serial bridge

Plug the ESP into the computer that will use it as a USB serial device. On firmware built with **USB CDC On Boot**, open the device's serial port in raw mode at 115200 and send the single byte `b` while the local console is active. Wait for `USB bridge on`. The physical serial connection now carries application bytes. From the remote TTY session, use `gpio usb status`, `gpio usb write HEX`, and `gpio usb read COUNT`, or the corresponding MCP tool. Reset the ESP to return to the provisioning console.

The connected computer sees a real serial device such as `/dev/ttyACM0`, `/dev/cu.*`, or `COM*`. When that computer runs TTY in a Web Serial browser, the existing pane USB picker can attach the ESP serial port to a Quick Tunnel host as a PTY. The XIAO ESP32-C6's built-in USB controller provides serial and JTAG. Other USB device classes need hardware with the relevant USB capability. [TTY Web Serial bridge](https://github.com/robit-man/tty#serial-device-passthrough) · [ESP32-C6 USB controller](https://docs.espressif.com/projects/esp-idf/en/stable/esp32c6/api-guides/usb-serial-jtag-console.html)

### ESP32-S3 USB peripheral profiles

For `peripheral.ino`, select the matching ESP32-S3 board, **USB Mode → USB-OTG (TinyUSB)**, and **USB CDC On Boot → Disabled**. Use Arduino-ESP32 3.3.12 or later with USB audio enabled, a partition scheme with LittleFS, and a data cable connected to the board's native USB connector. GPIO19 and GPIO20 carry USB and are reserved. On boards with separate USB and UART connectors, use the native USB connector for the selected peripheral. If the board stops appearing as a serial port, hold BOOT while resetting to enter the ROM downloader.

Connect to the board by relay key with the usual room password, if configured. The terminal command `usb status` shows the profile and whether a USB host has configured it. `usb mode PROFILE` saves the profile and reboots so the host can enumerate it. Reconnect using the same TTY key.

| Profile | What the attached computer sees | Remote controls |
|---|---|---|
| `serial` (default) | USB CDC serial port | Send `b` from the attached computer to enable the existing `gpio usb` bridge. Reset to return to the local console. |
| `hid` | Keyboard and relative mouse | `usb key USAGE [MODIFIERS]`, `usb mouse X Y [WHEEL [BUTTONS]]`, `usb release` |
| `drive` | Read/write 512 KiB FAT12 drive | Eject at the USB host before switching profiles. Import or export its image while another profile is active. |
| `audio` | USB microphone and speaker | Receive the attached computer's speaker output, send PCM to its microphone, or do both. |
| `off` | No application USB peripheral | TTY and GPIO remain available. |

Keyboard arguments are USB HID usage codes and a modifier bitmask. A key command sends one press and release. The mouse button mask uses 1 for left, 2 for right, and 4 for middle. Input is directed to the computer attached to the ESP32-S3. The firmware releases held buttons on disconnect or after 1.5 seconds without HID activity. On the setup hotspot, USB control requires a room password. If Wi-Fi is unavailable, send the single byte `u` over UART0 at 115200 baud to restore the serial profile. Eject a mounted drive first.

The profile is stored in NVS. The drive image has its own LittleFS file, separate from node settings and history. Replacing it stages a full image before switching to the new copy, so allow space for two images. Download first if you want a backup of the current drive contents.

For transfers, use Node.js 22 or later and a TTY checkout with its dependencies installed. Set `TTY_REPO` if that checkout is outside the directory containing `esp-tty`. Put the relay key in a local file and set `ESP_TTY_KEY_FILE` to its path. For a protected room, also set `ESP_TTY_PASSWORD_FILE`. `esp-peripheral.mjs` automatically uses this repository's `providers.production.json`. Override it with `ESP_TTY_ROUTES_FILE` if you use a custom build. Set `ESP_TTY_ROUTES_FILE` explicitly in the separate TTY GPIO MCP server environment; that upstream client otherwise defaults to its ESP-only subset, which may omit the MQTT or NATS carrier the node selected.

```sh
node esp-peripheral.mjs status
node esp-peripheral.mjs mode hid
node esp-peripheral.mjs key 4
node esp-peripheral.mjs mouse 12 -5
# Switch away from drive mode before transferring an image.
node esp-peripheral.mjs disk-read tty-drive.img
node esp-peripheral.mjs disk-write tty-drive.img
# Switch to audio mode before streaming.
node esp-peripheral.mjs audio capture > speaker.pcm
node esp-peripheral.mjs audio play < microphone.pcm
node esp-peripheral.mjs audio duplex < microphone.pcm > speaker.pcm
```

Audio uses raw 16 kHz, signed 16-bit little-endian mono PCM. Select the ESP-TTY audio device in the attached computer's sound settings. One remote client can stream at a time. The buffers are bounded and audio quality depends on the throughput and latency of the selected provider.

For a structured client, use the usual authenticated GPIO session with `op:"peripheral"` and `action:"status"`, `"mode"`, `"key"`, `"mouse"`, or `"release"`. Mode selection takes `mode`. Key takes `usage` and optional `modifiers`. Mouse takes `x`, `y`, and optional `wheel` and `buttons`. The `esp-peripheral.mjs` client implements the sector transfer and binary audio commands over the same session.

When changing the common firmware or portal, regenerate the standalone S3 sketch with `python3 build_peripheral.py`. For a custom provider registry, use `python3 configure.py registry.json /tmp/tty-peripheral --peripheral`.

### Structured GPIO API and MCP

Use a Noise control frame with JSON `{"type":"hello","v":1,"user":"gpio-agent","gpio":1}`. A GPIO client receives `gpio-ready` after room authentication. For a protected room, the node first sends `gpio-auth`; submit the room password as an encrypted terminal data frame ending in CR, then wait for `gpio-ready`. Use `ping` for idle keepalive and start a new session after a disconnect.

```json
{"type":"gpio","v":1,"id":1,"op":"mode","pin":"D0","mode":"out","value":0}
{"type":"gpio-result","v":1,"id":1,"pin":"D0","gpio":0,"mode":"out","label":"","value":0,"level":0,"adc":true,"ok":true}
```

Every request has a nonzero unsigned 32-bit `id`. Each reply echoes that ID and carries `ok`, or `ok:false` with an `error`. Supported operations are `list`, `read`, `mode`, `write`, `osc`, `label`, `reset`, `profiles`, `profile-save`, `profile-use`, `profile-delete` and `profile-boot`. Profile operations use `name`. `list` returns `board`, `chip`, and `pins`. If it also returns a `next` offset, send that offset as `start` in another `list` request. Access follows the node's existing relay key and room password policy.

An oscillator request uses `waveform`, a numeric `frequencyHz`, and optional `value`. PWM pin results include the requested `frequencyHz`, `waveform`, and output `level`. Single-pin reads and updates also report `maxFrequencyHz` and `resolutionBits`, plus `actualFrequencyHz` for hardware-timed square waves or `samplesPerCycle` for software-timed output. `value` is the normalized hardware duty readback for LEDC square waves. Software-timed waves return the configured level as `value` and the latest output duty as `duty`. Version 4 profiles store millihertz in a 64-bit field and load v1 through v3 profiles.

Bus requests use `op` set to `i2c`, `spi`, `uart`, or `usb` and an `action` from the console commands. Start requests use named pins, optional `hz` or `baud`, and optional SPI `mode`. Transfers use `hex`, `count`, and numeric I²C `address` where applicable. Reads and transfers return `hex` and `count`. Scans return the numeric `addresses` array.

```json
{"type":"gpio","v":1,"id":2,"op":"i2c","action":"xfer","address":72,"hex":"00","count":2}
```

Use TTY's local stdio MCP server for direct structured access from an agent. It uses the same encrypted protocol, so the node needs only its normal outbound broker connection. [Set up GPIO MCP](https://github.com/robit-man/tty#esp-tty-gpio-mcp)

## Installation and onboarding

### Dependencies

| Dependency | Installation |
|---|---|
| Arduino IDE | Install from [Arduino](https://www.arduino.cc/en/software) |
| ESP32 by Espressif Systems | Boards Manager; Arduino-ESP32 3.3.13 or later recommended for the ECDHE-RSA retry |
| WebSockets by Markus Sattler | Library Manager; use a current compatible 2.7.x release with ESP32 certificate-bundle support; provides `WebSocketsClient.h` |
| ArduinoJson | Library Manager, 7.x |
| WiFi, AsyncUDP, Preferences, LittleFS, mbedTLS, ESP-IDF APIs | Bundled with the ESP32 core; do not install desktop equivalents |

1. Put the sketch in a directory with the same basename as its `.ino` file.
2. For `node.ino`, select **XIAO_ESP32C6** (or the matching board) and its serial port. The standalone BLE-enabled sketch fits **No OTA**, which changes the flash layout. To use the XIAO ESP32-C6 default partition table, generate the [filesystem-backed build](#filesystem-backed-build) and add `-DTTY_BLE=0` to a `build_opt.h` file in the generated firmware sketch folder. For `peripheral.ino`, use the [ESP32-S3 USB settings](#esp32-s3-usb-peripheral-profiles) above.
3. Compile and upload. Check the reported app size when adding optional transport families. If a custom build needs a larger app partition, back up NVS and LittleFS before changing the layout. Some Arduino partition tables label the filesystem partition `spiffs` even when used with LittleFS.
4. Open the serial monitor at **115200 baud** for diagnostics.
5. Open the TTY frontend configured for a provider the node uses after the node is registered.

> Preserve NVS and LittleFS when upgrading if you want to retain the node's key, configuration and history. A full flash erase can change the key and destroy chat history. Use a deliberate backup/erase procedure when repurposing flash from an old SPIFFS project.

For a bench ESP32-C6 with a verified defective SRAM word above the ROM stack, add `-DTTY_C6_BAD_SRAM_WORD=ADDRESS` to that board's `build_opt.h`. The build excludes the containing 32 bytes from the ESP-IDF heap and reports the excluded range on USB serial. Standard builds leave this flag unset. [ESP-IDF heap initialization](https://github.com/espressif/esp-idf/blob/v5.5.3/components/heap/heap_caps_init.c)

### First boot

1. The node creates or loads its identity and starts an open hotspot named `TTY-NODE-<device ID>`. Send `s` on the USB serial console at 115200 baud for status, or `p` to reopen the hotspot.
2. Join that Wi-Fi from a phone or computer. Open the captive portal or browse to `http://192.168.4.1/`. If your device saved a password for this hotspot from an earlier build, forget that Wi-Fi entry before joining.
3. Start using the local terminal immediately. The top-left arrow opens the live pin drawer. Open **Device settings** for the relay key, text size, and connection details.
4. To connect the board to an upstream network, open **Wi-Fi setup**, scan or enter an SSID, and enter that network's password if required.
5. The default room opens directly. To require a password, select **Password protected** and set one using 8–64 printable ASCII characters.
6. Select **Connect**. The ESP associates with Wi-Fi, obtains an IP, checks Internet reachability, synchronizes time and registers its outbound TLS WebSocket. Only then is the new Wi-Fi profile and global room configuration committed.
7. Once relay registration is acknowledged and configuration is saved, select **Finish**, or allow the setup AP to close automatically after five minutes of successful registration.
8. Return to your usual network, open [TTY](https://robit-man.github.io/tty/), and enter the key and optional nickname. If the room is protected, enter its password at the terminal prompt.

The captive portal serves the complete local interface from the node. The terminal uses the same command editor, GPIO and bus commands, chat, and room password rules as the relay connection. Touch devices get terminal keys above the keyboard.

### Every subsequent boot

A configured node opens its setup hotspot for 20 seconds before attempting saved Wi-Fi. A phone or computer joining the hotspot during that period holds setup mode. Use the local terminal while that device stays associated.

- No station joins: automatically select a saved network after 20 seconds.
- At least one station joins: hold setup until everyone leaves, the operator submits a configuration, or selects **Use saved networks**.
- Everyone leaves: wait five seconds to tolerate transient reconnects, then automatically select a saved Wi-Fi profile.
- Select **Use saved networks**: resume automatic selection immediately, discarding any uncommitted candidate.
- Closing the captive browser alone does not necessarily disconnect the Wi-Fi station. Use the button or leave the setup Wi-Fi.
- If nothing has ever been configured, leave the captive AP open indefinitely.

```mermaid
flowchart TD
    Power["Power on"] --> AP["Start setup hotspot"]
    AP --> Saved{"Saved profiles?"}
    Saved -->|No| Setup["Configure first Wi-Fi"]
    Saved -->|Yes| Window["20-second setup window"]
    Window -->|Station joins| Hold["Hold configuration"]
    Window -->|Nobody joins| Scan["Select saved Wi-Fi"]
    Hold -->|Leave AP for 5s or resume| Scan
    Hold -->|Connect| Test["Test candidate"]
    Setup --> Test
    Test -->|Relay ready| Commit["Commit profile"]
    Commit --> Online["TTY online"]
    Scan --> Online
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

## Multiple saved Wi-Fi networks

v14 keeps up to **eight** Wi-Fi profiles in nonvolatile memory. Each profile contains an SSID and its Wi-Fi password (empty for open networks). Room access is global, not attached to a particular SSID. Moving between networks never changes the node key or chat history.

### Managing profiles

1. Power-cycle the node and join its setup AP during the 20-second window.
2. Select a saved network from **Saved networks**, scan for a nearby network, or enter a new SSID manually.
3. For an existing SSID, **Use saved Wi-Fi password** reuses the credential without exposing it to the browser. Uncheck to change it.
4. **Connect** tests the configuration and saves it only after relay registration succeeds. A matching SSID is updated, not duplicated; a new SSID is appended without discarding others.
5. **Save Wi-Fi for later** stores credentials immediately without testing the network, including networks not currently in range. It is available after the initial setup when no Wi-Fi connection or scan is in progress; it does not change room access.
6. In **Wi-Fi setup**, select an entry under **Saved networks** and choose **Forget**. The list stays visible while connected. Forgetting the active network disconnects it and leaves setup available. You can remove the last saved network and keep your existing chat access settings. The list is capped at eight profiles.
7. Select **Use saved networks**, or disconnect the setup Wi-Fi during the boot window, to start automatic selection.

### Automatic network selection and failover

- On normal boot, perform an asynchronous Wi-Fi scan. Match only saved SSIDs and compatible open/protected security types; sort visible matches by strongest observed RSSI, descending.
- Try one profile at a time. Saved profiles absent from the scan are tried subsequently in stored order, so hidden SSIDs and scan misses can still work.
- Each automatic association attempt has a 20-second deadline; an explicitly submitted manual connection has 45 seconds. The node does not switch merely because another access point is stronger while the current connection remains healthy.
- A profile is usable when it has DHCP connectivity and a successful TTY relay registration. If the relay remains unavailable for 60 seconds after association, the node can try the next saved profile.
- If the current Wi-Fi connection is lost, restart discovery. If all profiles fail, open the recovery AP and begin another scan after a 15-second idle retry delay whenever no setup station is connected. If no saved SSID appears in a successful scan, the recovery AP opens before blind attempts.
- An attached setup operator or active phone-assisted routing prevents automatic relay-failure switching; this lets the operator authorize a legitimate captive login. An association failure can return to idle recovery rather than silently picking another network while someone is configuring.
- A failed manually submitted candidate is never committed; if saved profiles exist and the operator leaves, selection can return to the previously saved profiles. **Use saved networks** explicitly cancels an outstanding candidate.

This is reconnect/failover, not seamless Wi-Fi roaming: changing networks can interrupt active Noise sessions. Clients can reconnect using the same key and recover persisted history.

```mermaid
flowchart TD
    S["Scan saved networks"] --> R["Rank visible matches by RSSI"]
    R --> T["Try next saved profile"]
    T --> D{"DHCP acquired?"}
    D -->|Yes| A{"Relay registered?"}
    D -->|No: timeout| N{"More profiles?"}
    A -->|Yes| O["Online"]
    A -->|No: timeout, no operator| N
    A -->|Operator present| P["Phone authorization / recovery"]
    P --> A
    N -->|Yes| T
    N -->|No| W["Recovery AP; wait 15s when idle"]
    W --> S
    O -->|Wi-Fi lost| S
```

### Upgrading an existing node

The old NVS `config` blob is read as the first Wi-Fi profile if the new `wifi-profiles` record does not exist. Its room password verifier is preserved. The next profile save or deletion writes the new bounded profile record, leaving the legacy blob untouched. Forget removes a profile from the active list; it is not a secure erase of old flash sectors or the legacy blob. No flash erase is required. Downgrading to older firmware uses the legacy single-profile configuration, not later v14 edits.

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

For the optional legacy relay profile only, the ESP opens an outbound, certificate-verified TLS WebSocket to a configured operator-approved relay (the hostname below is illustrative, not a stock provider):

```http
GET /v1/host/{address} HTTP/1.1
Host: relay.example.net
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
Host: relay.example.net
X-TTY-Lookup: {lookup}
```

The successful response body is the 64-character lowercase routing address as text. A lookup entry does not necessarily mean the host is online. Lookup and registration must share the same rendezvous directory.

Next, the browser opens:

```text
wss://relay.example.net/v1/terminal/{address}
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
| GET | `/` | Embedded local terminal and captive onboarding |
| GET | `/info` | Node key, CSRF token, connection status, saved SSIDs and network scan results |
| POST | `/tty` | Attach a local terminal, exchange terminal records, or read the pin drawer |
| POST | `/save` | Stage a new/updated profile and global room access; commit after relay ready |
| POST | `/remember` | Save a Wi-Fi profile for later without network verification (idle setup only) |
| POST | `/forget` | Remove a saved SSID. Disconnect if that SSID is active or being joined |
| POST | `/resume` | End setup and begin automatic selection from saved profiles |
| POST | `/scan` | Request Wi-Fi scan when not joining/online |
| POST | `/nat` | Request temporary phone routing |
| POST | `/stop` | Stop phone routing |
| POST | `/verify` | Recheck Internet/relay connectivity |
| POST | `/finish` | Close setup AP after successful registration and configuration save |

Mutating endpoints accept URL-encoded form data with the current `csrf` token. For `/save`, fields are `ssid`, `wifi`, `mode` (open, locked or keep), `room` (the new room password when locked), and optional `reuse=1` (reuse the saved credential for that exact SSID). `/remember` accepts `ssid`, `wifi` and optional `reuse=1`; `/forget` accepts `ssid`. All require the current CSRF token. The `/info` response includes `profiles` (array of SSID strings only), `maxProfiles`, `activeSSID`, `canManage`, `canKeepAccess`, and `bootSetup`. No stored Wi-Fi password is returned. SSID is 1–32 bytes; Wi-Fi password is empty for an open upstream network, 8–63 bytes for a normal passphrase or 64 hexadecimal characters. A successful POST typically returns HTTP 202 because work runs asynchronously in the main loop. Validation and state errors use 400, 403 or 409; an internal password-derivation failure returns 500.

The status endpoint exposes separate Wi-Fi association, IP, Internet probe, time synchronization, relay state/detail and configuration state. The node uses an AP-bound wildcard DNS responder for captive discovery (IPv4 address answers, no recursive DNS) and redirects unrecognized local HTTP requests back to the portal while phone routing is off. The setup API checks the local AP interface and host, and requires a random 128-bit CSRF token for POST requests. An HTTP 204 probe response is only a reachability hint; a registration acknowledgment is the authoritative success condition.

`POST /tty` accepts `action=attach|io|pins|close`, an `id`, the AP's `csrf`, and optional `data`, `cols`, or pin-page `start`. The first attach omits the ID. Terminal output includes its ANSI sequences and an `X-TTY-Session` header. The ID is scoped to the station's IP. The room password is required before reading pin state when room protection is enabled. Local sessions expire after 30 seconds of inactivity.

Send `action=gpio` with a JSON `request` to run the same structured GPIO operations as MCP. Send `samples=1` with an authenticated I/O request to receive `X-TTY-Pins`. It contains three hexadecimal digits per pad in list order, with a leading hyphen for a pad without a reading.

### Filesystem-backed build

Generate the firmware and a one-time installer to store the TLS certificate bundle and compressed portal in LittleFS. The stock partition table labels this data partition `spiffs`.

```sh
python3 configure.py providers.production.json /tmp/node-filesystem --filesystem-assets
```

Upload the sketch in `/tmp/node-filesystem-assets` first. Wait for `TTY assets ready` on USB serial at 115200 baud, then upload the sketch in `/tmp/node-filesystem`. The installer writes and verifies `/tty-ca.bin` and `/tty-portal.gz` while preserving other LittleFS files. The firmware checks their sizes and SHA-256 hashes before using them. Use the installer again when those assets change. The original `node.ino` also supports standalone Arduino uploads with the assets embedded.

To regenerate the embedded portal after editing `portal.html`, run `python3 embed_portal.py` with Terser 5.46.1 and Python `zopfli` 0.2.3.post1 installed. The generated sketch already includes the portal for Arduino builds. Use `python3 embed_portal.py --check` to verify it.

## Persistent storage and resource limits

The ESP is designed for constrained flash and RAM, with bounded records and dynamic peers. Actual usable capacity depends on the board, core, partition table, TLS memory and relay limits.

| Item | Representation |
|---|---|
| Identity seed | 32-byte NVS value, namespace `tty-node` |
| Wi-Fi / room configuration | NVS `wifi-profiles` blob with up to eight SSIDs and credentials; global room password verifier and salt |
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
| Saved Wi-Fi profiles | 8 |
| Boot setup window / disconnect grace | 20 / 5 seconds |
| Automatic scan timeout / idle retry delay | 15 / 15 seconds |
| Message body | 205 printable ASCII bytes |
| Nickname | 24 allowed characters |
| History replay | Up to 32 recent records |
| Chat posting interval | At least 600 ms per peer |
| Peer admission heap reserve | 48 KiB plus peer object; largest free block at least 16 KiB |
| Password derivation | PBKDF2-HMAC-SHA-256, 100,000 iterations, random 16-byte salt, 32-byte verifier |
| Failed password attempts | 3 per peer; global attempt throttle of 1.5 seconds |
| Pending session timeout | 90 seconds |
| Automatic / manual association timeout | 20 / 45 seconds |
| Relay recovery timeout | 60 seconds |
| Registration ACK timeout | 15 seconds |
| Roster write interval | At least 5 seconds |
| Firmware source | ~84 kB (source text including embedded captive UI; not compiled flash usage) |

Thirty-two slots are a compile-time upper bound, not a benchmark or guaranteed simultaneous user count. The actual relay may impose a much lower cap. Source sizes likewise do not predict compiled binary size.

## Security model

**Trust boundary:** the browser and ESP are the encrypted-session endpoints. The relay is infrastructure for registration, discovery and forwarding. TLS protects each network connection to the relay; Noise protects the terminal payload across that relay.

- The 64-hex key is a high-entropy shared capability, rather than a public address that can safely be published. A leaked key permits relay and Noise authentication attempts; room protection is a separate application-level check.
- Distinct derivations separate host registration from client admission. Obtaining a client key does not reveal the host registration secret.
- Noise uses fresh ephemeral X25519 keys and separate send/receive keys. The shared PSK does not establish unique asymmetric device or user identities; key holders can authenticate as Noise participants.
- The ESP decrypts messages to implement the room. Other admitted users receive messages from the ESP; this is not peer-to-peer sender-only encryption or a zero-knowledge server.
- The relay can observe connection timing, routing information, frame sizes and admission credentials, and can deny or interrupt service.
- The firmware validates the relay's TLS certificate using the ESP certificate bundle; a valid system clock is needed.
- The default setup hotspot is open. Devices that join it can access the HTTP portal, including provisioning. Use it in a trusted location. The terminal prompts for a room password when one is configured.
- Chat history and persisted Wi-Fi settings are not application-level encrypted at rest. Use suitable ESP flash encryption, secure boot and device protections if your deployment requires them.
- The implementation is not formally audited and has no per-user account system, key revocation, guaranteed service availability or delivery guarantee for arbitrary network failures.

## Troubleshooting

| Symptom | Check |
|---|---|
| `WebSocketsClient.h: No such file or directory` | Install WebSockets by Markus Sattler; resolve duplicate/obsolete installations |
| Sketch exceeds app partition | Update to the current sketch and tested dependencies. For a fixed provider set, use a smaller CA bundle. If you change the partition layout, back up NVS and LittleFS first. |
| Setup Wi-Fi visible but portal does not open | Open local AP IP manually; disable interfering VPN/cellular fallback if needed; check serial |
| Associated / DHCP OK, HTTP 204, still connecting | Wi-Fi succeeded. Investigate clock, TLS, DNS, WebSocket registration and relay availability |
| Node keeps selecting a different network | Automatic selection favors an available saved profile; a healthy relay connection is retained; inspect serial for chosen SSID |
| New Wi-Fi not saved | Connect must register with the relay before commit; alternatively use Save Wi-Fi for later in idle setup |
| Setup stays open at boot | Disconnect devices that automatically join the setup AP, or select Use saved networks |
| TCP/TLS error -9984 | mbedTLS certificate verification failure; check installed core/library, certificate bundle, hostname and clock; do not disable verification |
| TCP/TLS error -19584 or -19968 | Mbed TLS rejected an elliptic-curve key or signature. With Arduino-ESP32 3.3.13 and later, the node retries the same WebSocket endpoint using ECDHE-RSA with AES-GCM. The certificate chain and hostname still have to verify. The node continues to the next configured provider if the retry fails. |
| Lookup succeeds but WebSocket fails | Directory mapping may be stale; check exact node registration, admission, Origin policy and reverse-proxy upgrade support |
| Browser cannot authenticate over any TTY route | Use `s` to inspect the exact active carrier URL, clock and registration. The browser must include that native route; use `r` to force the next carrier if it cannot reach the current one. Verify the key privately. |
| Noise handshake fails | Wrong key, incompatible handshake implementation or incorrect relay binary forwarding |
| Connected, but asks for password | Expected for a protected room |
| Chat storage write failed | Check LittleFS mount, partition size and available flash space |
| Key changed after reflash | NVS erased, different board, or migration from an older identity scheme |

Serial commands at 115200 baud:

- `s` — print status, exact carrier URL, route position, Wi-Fi IP, clock and registration.
- `r` — force the next configured carrier while upstream Wi-Fi is connected; closes remote sessions and retries without changing the key or Wi-Fi profile.
- `p` — reopen the setup hotspot and print its name and local URL.
- `k` — print the private connection key; avoid exposing the output publicly.

**Current registry validation:** Run `python3 -m unittest discover -s tests -p 'test_transport_registry.py'` and `python3 build_peripheral.py --check`. These verify stock route generation, optional transport flags, and S3 regeneration; they are not live broker or firmware hardware tests. The revised registry still needs ESP32-C6 and ESP32-S3 compile/flash and browser Noise checks against each reachable public provider.

**Prior validation status.** A physical v22 build joined its saved Wi-Fi and preserved its key. Chromium completed a Noise handshake and ran `/who` over NATS, STOMP, and an independent HTTPS mailbox with Pointblank DNS blocked. The HTTPS case used a compact CA bundle. The board rejected a trusted chain with a mismatched name and a certificate from an untrusted issuer, then connected to the approved HTTPS provider. Wi-Fi roaming, peer capacity, and physical tests for the remaining carriers are pending.

With Arduino-ESP32 3.3.13, WebSockets 2.7.2, and ArduinoJson 7.4.3, the filesystem-backed XIAO ESP32-C6 image is **1,288,144 bytes**, leaving **22,576 bytes** in the default 1,310,720-byte app partition. Use that build for in-place updates on the default layout. Check the actual image size, including headers, before uploading a near-capacity build.

On a physical XIAO ESP32-C6, authenticated TTY checks read back the LEDC divider for 1,234.567 Hz, 312.5 kHz at eight bits, and 40 MHz at one bit. The firmware accepted sine at 1,250.125 Hz, triangle at 2,600.125 Hz, and saw at 3,100.125 Hz and reported their sampled resolutions. These are command and timer-register checks. GPIO frequency and shaped-wave fidelity were not measured with an oscilloscope.

Desktop Chromium and iPhone-emulated WebKit passed the local terminal tests on a fresh board with no saved upstream Wi-Fi. Earlier bus validation covered fractional oscillator profile recall, I²C empty scans and NACKs, SPI and UART internal loopbacks, and USB CDC binary data in both directions. I²C register access with an attached peripheral is pending.

On a computer associated with the setup hotspot while the board has no upstream connection, run `TTY_PLAYWRIGHT=/path/to/playwright/index.mjs node tests/portal-live.mjs`. It checks the terminal, live GPIO drawer, settings, cursor edits, watch screen and reload in desktop Chromium and iPhone-emulated WebKit. Use a bench XIAO ESP32-C6 with its LED in off mode. Set `ESP_PORTAL_FRESH=1` to require an unconfigured board or set `ESP_TTY_PASSWORD_FILE` to a private file for a protected room.

A generated registry enabling every native route family used **1,304,554 bytes** with the SDK CA bundle and **1,236,098 bytes** with a 528-byte test bundle containing two roots. Both builds use the same stock partition table. HTTPS polling uses the mailbox's length-delimited binary protocol over a verified TLS connection. It bounds header and response sizes and keeps a connection open when the mailbox allows it.

## Related projects and future directions

ESP-TTY builds on the protocol and onboarding ideas in:

- [robit-man/tty](https://github.com/robit-man/tty) — browser interpreter and TTY protocol.
- [robit-man/quick-tunnel](https://github.com/robit-man/quick-tunnel) — outbound tunnel host and rendezvous architecture.
- [robit-man/esp-captive-chat](https://github.com/robit-man/esp-captive-chat) — ESP captive onboarding inspiration.
- [Noise Protocol Framework](https://noiseprotocol.org/noise.html) — handshake specification.

The architectural primitive is a network-independent capability mapped to a live outbound connection. The node can move between networks and keep its identity; the existing TTY interpreter can resolve the same key regardless of the Wi-Fi network selected by the node.

A future compatible system could extend this primitive with independently hosted or replicated rendezvous directories, signed relay discovery descriptors, additional transport adapters, direct negotiated paths, node services other than chat, stronger onboarding and encrypted storage. Those are design directions, not features implemented by the current sketch.

The existing 64-character key carries entropy, not the location of a relay. For completely arbitrary rendezvous hosting without preconfigured endpoints, a shared bootstrap/discovery mechanism is still necessary.

---

**One device. One stable connection capability. One outbound tunnel. A locally persistent application.**
