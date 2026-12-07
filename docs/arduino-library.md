# ESP-TTY Arduino library specification

[The reference sketch](../node.ino) defines current behavior. This document specifies a future Arduino library derived from it. The library API, layout, and packaging described below are proposed. The published firmware remains the single-file sketch.

## Distribution and application entry point

Package the library as `EspTty` with Arduino Library Manager metadata, a public `src/EspTty.h` header, implementation under `src/`, and complete examples. The first architecture target is Arduino-ESP32 3.3.x, with the exact qualified core and library versions recorded for each release. The first examples cover the standalone node, an application that exchanges a sensor register over I²C, a GPIO-only control node, and an application that bridges a serial port. Install dependencies through Arduino's package tools. Maintain the dependency and license list in the library metadata and distribution.

The standalone example must reproduce `setup()` and `loop()` in [node.ino](../node.ino). It is the compatibility executable for the library. Once extraction is qualified, generate the downloadable standalone sketch from the same module source and generated resources. Keep the single-file entry point usable in the Arduino IDE without requiring the new library to install its own generated copy.

The following entry points are a proposed signature, with adapter and option lifetimes owned by the application.

```cpp
#include <EspTty.h>

EspTty::Node node;

void setup() {
  EspTty::Config config = EspTty::defaultsForBoard();
  EspTty::Status status = node.begin(config);
  // Handle a local initialization error before using node.status().
  (void)status;
}

void loop() {
  node.poll(millis());
}
```

- `begin` validates the board, storage, registry, and selected features, then starts local provisioning or a saved Wi-Fi profile. A successful return means local initialization succeeded. `status()` distinguishes Wi-Fi association, clock readiness, provider registration, and authenticated peers.
- `poll` owns application-level processing on one task. It services Wi-Fi, transports, handshakes, application requests, and bounded storage work. Each backend may use internal driver tasks. Adapter callbacks enqueue events for the owning task. The existing PWM timer remains independent and protects shared pin state.
- `end` closes transports and peers, clears in-memory session secrets, ends buses, and releases owned pins and driver resources. Releasing a pin or a device must preserve an embedding application's other resources. Report contention when an application already owns a peripheral.
- Defaults are declared in the node example, including routes, board pins, and startup behavior. In an existing sketch, the application supplies GPIO ownership, a serial port, network ownership, or alternative storage explicitly.

## Public service contracts

| Service | Operations | Result and lifetime |
| --- | --- | --- |
| `Node` | `begin(config)`, `poll(nowMs)`, `status()`, `end()` | The node copies scalar configuration and borrows injected adapters and immutable route and board tables until `end()`. Return initialization errors locally and make connection status queryable without blocking setup. |
| `Gpio` | `describeBoard()`, `describePin(pin)`, `read(pin)`, `setMode(pin, mode, initialValue)`, `write(pin, level)`, `oscillate(pin, wave, milliHz, level)`, `setLabel(pin, text)` | Resolve a pad or chip pin once to a board entry. Results distinguish its configured output and the sampled value. Store an oscillator's frequency as an unsigned integer in milliHz. |
| `Profiles` | `list()`, `save(name)`, `apply(name)`, `erase(name)`, `setBoot(name)`, `clearBoot()` | Mutations return success only after storage accepts the new record or GPIO has applied the requested settings. Roll back a failed apply. Store names as validated ASCII, up to 15 bytes. |
| `I2c` | `begin(sda, scl, hz)`, `scan(out)`, `transfer(address, tx, rx)`, `end()` | An empty transmit or receive span represents a read or write. A nonempty transmit and receive pair uses a repeated start. Keep probe, address, timeout, NACK and pin-conflict errors distinguishable. |
| `Spi` | `begin(sck, mosi, miso, cs, hz, mode)`, `exchange(tx, rx)`, `end()` | Equal-length byte spans. Hold chip select active for the entire transaction and deassert it on completion or failure. |
| `SerialPort` | `begin(settings)`, `tryRead(rx)`, `tryWrite(tx)`, `end()` | Return actual byte counts and overrun status. Borrow either a UART implementation or an Arduino stream with a bounded adapter. Native USB CDC also requires the physical bridge authorization. |

The library API uses caller-owned buffers for byte I/O and scan and listing results. Callers may reuse them once a synchronous call returns. The wire-facing GPIO API keeps the reference's 64-byte bus transfer limit. Any optional streaming API needs separate negotiation and bounded backpressure, with compatibility tests for peers that only understand request/reply.

## Module boundaries

| Module | Reference in [node.ino](../node.ino) | Contract |
| --- | --- | --- |
| Node and diagnostics | `setup`, `loop`, `relayDiagnostic`, `serviceTransport` | Own lifecycle and status, deadlines, reconnect scheduling, and cooperative work. Expose coarse events without key material or payloads. |
| Board and platform | `gpioPins`, `gpioReserved`, `gpioAnalogChannel`, clock, RNG, and storage calls | Supply a board descriptor, clock, entropy, timing, and device adapters. Protect flash, USB, boot, and runtime-owned pins. An unknown board has GPIO disabled until given a compatible descriptor. |
| Persistent state | `Preferences` and `LittleFS` initialization, `loadProfiles`, `gpioLoad`, `gpioSave`, `persist`, `saveRoster` | Preserve existing NVS and LittleFS formats, validation, bounded rotation, and power-loss behavior. Provide storage adapters separately for identity/config and chat. |
| Identity | `deriveIdentity`, `restoreRoute`, `rememberRoute` | Generate and store the device seed once. Derive the existing capability, lookup, admission, registration, and route-cache identifiers. Expose only public or scoped derivations to brokers. |
| Wi-Fi and provisioning | `WifiProfile`, `startSavedSearch`, `tryNextSaved`, `startPortal`, `closePortal`, `startDNS`, `stopNAT` | Own association and roaming in the standalone example. Offer an application-managed Wi-Fi mode. Keep setup AP, HTTP and phone routing separable and explicitly enabled by the chosen example. |
| Portal | `TinyHttp`, `setupHttp`, `portalTerminal`, `PORTAL_GZIP`, [portal source](../portal.html), [embed script](../embed_portal.py) | Serve bounded local request handlers and versioned static assets. Share the terminal and GPIO services with relay sessions. Preserve the protected AP, Wi-Fi onboarding, room admission and local session lifetime. |
| Provider registry and transport manager | `RouteConfig`, `ROUTES`, `startTunnel`, `serviceTransport`, [registry generator](../configure.py), [stock registry](../providers.production.json) | Build from a local registry. Pick usable routes, honor per-provider backoff, cache success, and reconnect. Operate without a required directory or hosting origin. Compile optional adapters and trust assets only when selected. |
| Carrier adapters | `event`, `brokerFeed`, `brokerReceive`, `brokerPublish`, MQTT, NATS, Nostr, STOMP, Centrifugo, HTTP code paths | Register or subscribe and exchange ordered bounded frames. Configured adapters own their TLS certificate verification, connection resources, and provider-specific limits. Forward the same envelope to the session layer. |
| Noise and room authentication | `noise`, `x25519`, `gcm`, `secure`, `onFrame`, `enterRoom` | Keep capability-based Noise and room authentication independent of the carrier. Derive fresh session keys per connection and destroy them on close. Do not dispatch an application request until both checks succeed. |
| Terminal and chat | `Peer`, `submit`, line editor, `history`, `replayFile`, `gpioConsole` | Own per-peer history, cursor, prompt, watch display and command dispatch. Register application commands that receive structured input and a bounded output writer after room admission. |
| GPIO and profiles | `PinSetting`, `gpioApply`, `gpioApplyProfile`, `gpioWaveTick`, `gpioMapCell`, `gpioRender` | Share board pad resolution, pin leasing and rollback across GPIO, ADC, PWM, and buses. Persist the existing profile record. Expose typed results including unsupported pins, allocation failure and conflict. |
| Peripheral and USB serial I/O | `GpioBusConfig`, `gpioBusCommand`, `gpioI2cTransfer`, SPI and UART branches, USB CDC bridge in `loop` | Exchange bytes independently of JSON and the terminal. Keep bus transactions and queues bounded, preserve explicit chip-select and repeated starts, and allow injection of an application-owned serial stream. |
| Application protocol and MCP | `gpioCommand`, `gpioReply`, GPIO hello/room paths, [TTY MCP adapter](https://github.com/robit-man/tty/blob/main/scripts/esp-mcp.mjs) | Map typed operations to the existing wire schema and errors. The host-side MCP layer remains outside the firmware package. Browser terminal and MCP use the same GPIO service and session middleware. |

## Interfaces and ownership

**Carrier.** A carrier takes an immutable route config and local registration material scoped to that carrier. Its interface starts, polls, sends a complete frame, and closes. Events report registration, a frame, backpressure, or loss. Frame validation, authentication, and dispatch all happen above it. A lost carrier invalidates its ordered peer streams. A new stream must run a fresh Noise handshake. On memory-constrained targets the default may run one active provider with others in rotation. Targets with capacity may add parallel discovery without changing the identity or session contracts.

**Application.** Command handlers receive an admitted peer context, immutable arguments, and a bounded output handle. The application task serializes mutations to shared peripherals and profiles. GPIO and bus services use typed methods that take a pin descriptor or byte span and return a result or typed error. The console parser and JSON codec translate those results into current terminal and control messages. Custom binary protocols can extend the application layer with a versioned control message, retaining the same authentication and bounded frame model. Broker adapters never run GPIO commands.

**Peripherals.** Board pad names and raw chip GPIOs resolve to the same ownership records. A bus acquires all its pins before changing hardware and releases them on close. A profile that needs a bus-owned pin fails before applying any outputs. Hardware drivers are replaceable under the same contract. The reference build uses open-drain software I²C to fit the C6 partition, native SPI, UART1, and native USB CDC where available. USB CDC exposes the attached computer's serial link after physical opt-in. An ESP32-C6's fixed USB Serial/JTAG peripheral cannot provide USB-host, USB/IP, mass storage, or arbitrary USB device emulation. [ESP32-C6 USB controller](https://docs.espressif.com/projects/esp-idf/en/stable/esp32c6/api-guides/usb-serial-jtag-console.html)

**Platform port.** Clock and RNG, cryptography, transport TLS, storage, Wi-Fi, pins, timings, and serial must have narrow ports so host fixtures can call the codecs and state machines. Keep register-level ESP UART code behind the platform interface. An Arduino target without equivalent Wi-Fi, TLS, secure randomness, storage, or pins may build individual modules it supports. Full-node support on that target requires a qualified implementation of every enabled platform port.

## Compatibility requirements

- Preserve the namespace `tty-node`, 32-byte `seed`, `wifi-profiles`, `last-route`, and legacy `config` migration. Preserve the exact relay key across library upgrades and use a distinct, explicitly configured namespace for a deliberate second identity.
- Preserve `/chat.log`, `/chat.old`, and `/peers.json`, record layout and checksums, roster rebuild, and existing limits. A failed filesystem mount on an existing installation keeps its saved data.
- Preserve the v1/v2 GPIO profile migrations and v3 milliHz records, pin modes, labels, and validated boot selection. New persistent schema versions need golden files and downgrade or recovery instructions. SPI, I²C, UART, and USB bridge state remains transient.
- Preserve the 64-hex capability derivations, native topic namespace, client ID and frame kinds, Nostr compatibility, Noise prologue and roles, control frame and application payload limits, room password flow, and GPIO request IDs and errors. The reference [protocol specification](../README.md#wire-protocol-specification) is the wire source of truth.
- The default public example must work from any compatible TTY deployment with a common configured route. Operator-selected provider profiles may use native relay, NATS, MQTT, Nostr, HTTPS, STOMP, or Centrifugo where qualified. Browser discovery gateways remain separate from native ESP implementations. Provider availability is a deployment property.
- Never publish raw capabilities, room credentials, decrypted frames, or ephemeral cipher keys to providers or diagnostics. Keep TLS verification, current SNI and trust behavior, and per-connection resource bounds.

## Extraction and release gates

1. Freeze fixtures from the reference sketch for capability derivation, broker envelopes, Noise transcripts, GPIO messages, NVS blobs and LittleFS logs. Add invalid length, stale session, bad authentication, and interrupted-operation fixtures. Capture hardware timing and free-memory baselines on the stock XIAO ESP32-C6 build.
2. Extract portable codecs, GPIO commands and state machines first. Use the standalone example and compatibility fixtures to compare externally observable behavior. Extract platform, storage, Wi-Fi and setup portal ports, then carrier adapters and runtime ownership. Retain reference comparisons at each change.
3. Build the standalone artifact, installed library examples, and feature subsets for the supported core versions and board matrix. The default XIAO ESP32-C6 build must fit the stock 1,310,720-byte application partition. Track flash, static RAM, peak stack and TLS heap. Confirm disabled adapters link no driver or trust-store payload.
4. Upgrade a physical node without erasing flash. Verify same key, Wi-Fi selection, profiles, chat, reconnect, and rollback of a failed save. Use a real browser and stdio MCP client over each configured provider. Include independent provider outages and invalid end-to-end handshakes. Record simulator and live-provider results separately.
5. Test board pin maps, PWM duty and measured frequency, I²C with a known register device, SPI with a loopback or known peripheral, UART with known bytes and overflow, and bidirectional USB CDC with a physically attached computer. Add a native USB picker to the test only where the browser supports Web Serial. Test contention, app-managed Wi-Fi, and resource release for a sketch using its own drivers.
6. Publish the library, generated sketch and versioned interoperability notes only after examples and package install are reproduced on a clean machine. Document the qualified providers and boards separately from experimental adapters.
