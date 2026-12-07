// Native USB profiles on ESP32-S3. Only the selected profile registers
// descriptors during boot. The peer protocol and NVS identity are shared.
enum PeripheralMode : uint8_t { PeripheralSerial, PeripheralHID, PeripheralDrive, PeripheralAudio, PeripheralOff };
static constexpr const char *peripheralModes[] = {"serial", "hid", "drive", "audio", "off"};
static PeripheralMode peripheralMode = PeripheralSerial;
static uint32_t peripheralRestartAt = 0;
static bool peripheralRestart = false, peripheralReady = false;
static USBCDC *peripheralCDC = nullptr;
static Peer *peripheralHidPeer = nullptr;
static uint32_t peripheralHidAt = 0, peripheralKeyAt = 0;
static bool peripheralKeyDown = false;
static uint8_t peripheralButtons = 0;

static Stream &peripheralConsole() {
  return peripheralCDC ? static_cast<Stream &>(*peripheralCDC) : static_cast<Stream &>(Serial);
}

static constexpr uint32_t peripheralSector = 512, peripheralSectors = 1024;
static constexpr uint32_t peripheralDiskSize = peripheralSector * peripheralSectors;
static constexpr char peripheralDiskPath[] = "/tty-usb.img";
static constexpr char peripheralTempPath[] = "/tty-usb.tmp";
static File peripheralDisk, peripheralUpload;
static Peer *peripheralDiskPeer = nullptr;
static uint32_t peripheralDiskOffset = 0, peripheralDiskRevision = 1;
static USBMSC *peripheralMSC = nullptr;
static std::atomic<bool> peripheralMedia{false};

// A small, preformatted FAT12 volume in its own file. The host sees this
// image only. LittleFS, room configuration, and credentials stay private.
static bool peripheralCreateDisk() {
  if (!fsOK) return false;
  if (LittleFS.exists(peripheralDiskPath)) {
    File disk = LittleFS.open(peripheralDiskPath, "r");
    return disk && disk.size() == peripheralDiskSize;
  }
  File disk = LittleFS.open(peripheralTempPath, "w");
  if (!disk) return false;
  uint8_t sector[peripheralSector]{};
  static constexpr uint8_t boot[] = {
    0xeb, 0x3c, 0x90, 'E','S','P','-','T','T','Y',' ',
    0x00, 0x02, 1, 1, 0, 2, 64, 0, 0x00, 0x04, 0xf8, 3, 0,
    32, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0x29,
    0x54, 0x54, 0x59, 0x01, 'T','T','Y',' ','D','R','I','V','E',' ',' ',
    'F','A','T','1','2',' ',' ',' '
  };
  bool complete = true;
  for (uint32_t lba = 0; lba < peripheralSectors && complete; ++lba) {
    if (lba < 8) {
      memset(sector, 0, sizeof sector);
      if (lba == 0) {
        memcpy(sector, boot, sizeof boot);
        sector[510] = 0x55; sector[511] = 0xaa;
      } else if (lba == 1 || lba == 4) {
        sector[0] = 0xf8; sector[1] = 0xff; sector[2] = 0xff;
      } else if (lba == 7) {
        memcpy(sector, "TTY DRIVE  ", 11);
        sector[11] = 0x08;
      }
    } else if (lba == 8) {
      memset(sector, 0, sizeof sector);
    }
    complete = disk.write(sector, sizeof sector) == sizeof sector;
    if (lba % 32 == 0) delay(1);
  }
  disk.flush();
  complete = complete && disk.size() == peripheralDiskSize;
  disk.close();
  if (complete && LittleFS.rename(peripheralTempPath, peripheralDiskPath)) return true;
  LittleFS.remove(peripheralTempPath);
  return false;
}

static bool peripheralSeek(uint32_t lba, uint32_t offset, uint32_t length) {
  if (!peripheralMedia.load() || lba >= peripheralSectors || offset >= peripheralSector) return false;
  const uint32_t position = lba * peripheralSector + offset;
  return length <= peripheralDiskSize - position && peripheralDisk.seek(position);
}

static int32_t peripheralReadDisk(uint32_t lba, uint32_t offset, void *data, uint32_t length) {
  if (!peripheralSeek(lba, offset, length)) return -1;
  return peripheralDisk.read(static_cast<uint8_t *>(data), length) == length ? length : -1;
}

static int32_t peripheralWriteDisk(uint32_t lba, uint32_t offset, uint8_t *data, uint32_t length) {
  if (!peripheralSeek(lba, offset, length)) return -1;
  const size_t bytes = peripheralDisk.write(data, length);
  peripheralDisk.flush();
  return bytes == length ? length : -1;
}

static bool peripheralDiskStartStop(uint8_t, bool start, bool eject) {
  if (eject && !start) {
    peripheralDisk.flush();
    peripheralMedia.store(false);
    peripheralMSC->mediaPresent(false);
  }
  return true;
}

static void peripheralClearUpload() {
  peripheralUpload.close();
  LittleFS.remove(peripheralTempPath);
  peripheralDiskPeer = nullptr;
  peripheralDiskOffset = 0;
}

static constexpr unsigned peripheralSampleRate = 16000, peripheralPCMBlock = 640;
static constexpr unsigned peripheralCaptureBlock = peripheralPCMBlock * 3;
static USBAudioCard *peripheralAudio = nullptr;
static StreamBufferHandle_t peripheralSpeaker = nullptr, peripheralMic = nullptr;
static Peer *peripheralAudioPeer = nullptr;
static bool peripheralCapture = false, peripheralPlayback = false;
static bool peripheralCaptureActive = false;
static SemaphoreHandle_t peripheralCaptureLock = nullptr;
static std::atomic<bool> peripheralMicOpen{false};
static uint32_t peripheralMicAt = 0, peripheralCaptureAt = 0;
static uint8_t peripheralMicPending[peripheralPCMBlock]{};
static size_t peripheralMicUsed = 0, peripheralMicSent = 0;

static void peripheralAudioData(void *data, uint16_t bytes) {
  if (xSemaphoreTake(peripheralCaptureLock, 0) != pdTRUE) return;
  if (peripheralCaptureActive && bytes % 2 == 0 &&
      xStreamBufferSpacesAvailable(peripheralSpeaker) >= bytes) {
    xStreamBufferSend(peripheralSpeaker, data, bytes, 0);
  }
  xSemaphoreGive(peripheralCaptureLock);
}

static void peripheralAudioEvent(void *, esp_event_base_t, int32_t, void *data) {
  auto *event = static_cast<arduino_usb_audio_card_event_data_t *>(data);
  if (event->interface_enable.interface == UAC_INTERFACE_MIC) peripheralMicOpen.store(event->interface_enable.enable);
}

static void peripheralReleaseHid() {
  peripheralHidPeer = nullptr; // The service loop retries release while an endpoint is busy.
}

static void peripheralStopAudio() {
  if (peripheralCaptureLock) {
    xSemaphoreTake(peripheralCaptureLock, portMAX_DELAY);
    peripheralCaptureActive = false;
    xStreamBufferReset(peripheralSpeaker);
    xSemaphoreGive(peripheralCaptureLock);
  }
  peripheralAudioPeer = nullptr;
  peripheralCapture = peripheralPlayback = false;
  peripheralMicUsed = peripheralMicSent = 0;
  if (peripheralMic) xStreamBufferReset(peripheralMic);
}

static void peripheralDetach(Peer &p) {
  if (peripheralHidPeer == &p) peripheralReleaseHid();
  if (peripheralDiskPeer == &p) peripheralClearUpload();
  if (peripheralAudioPeer == &p) peripheralStopAudio();
}

static bool peripheralSetMode(unsigned mode) {
  if (prefs.putString("usb-mode", peripheralModes[mode]) == 0) return false;
  peripheralReleaseHid();
  peripheralStopAudio();
  peripheralRestart = true;
  peripheralRestartAt = millis();
  return true;
}

static void peripheralBoot() {
  const String saved = prefs.getString("usb-mode", "serial");
  for (unsigned mode = 0; mode < sizeof peripheralModes / sizeof *peripheralModes; ++mode) {
    if (saved == peripheralModes[mode]) peripheralMode = static_cast<PeripheralMode>(mode);
  }
  if (fsOK) LittleFS.remove(peripheralTempPath);
  switch (peripheralMode) {
    case PeripheralOff:
      peripheralReady = true;
      return;
    case PeripheralSerial: {
      static USBCDC cdc;
      peripheralCDC = &cdc;
      cdc.setTxTimeoutMs(40);
      cdc.begin(115200);
      break;
    }
    case PeripheralHID: {
      // Register the combined keyboard and mouse with HID report IDs.
      static USBHID hid(HID_ITF_PROTOCOL_NONE);
      static USBHIDKeyboard keyboard;
      static USBHIDMouse mouse;
      break;
    }
    case PeripheralDrive: {
      if (!peripheralCreateDisk()) return;
      peripheralDisk = LittleFS.open(peripheralDiskPath, "r+");
      if (!peripheralDisk) return;
      static USBMSC msc;
      peripheralMSC = &msc;
      msc.vendorID("ESP-TTY");
      msc.productID("TTY Drive");
      msc.productRevision("1.0");
      msc.onRead(peripheralReadDisk);
      msc.onWrite(peripheralWriteDisk);
      msc.onStartStop(peripheralDiskStartStop);
      if (!msc.begin(peripheralSectors, peripheralSector)) return;
      msc.isWritable(true);
      peripheralMedia.store(true);
      msc.mediaPresent(true);
      break;
    }
    case PeripheralAudio: {
      peripheralSpeaker = xStreamBufferCreate(peripheralPCMBlock * 6, 1);
      peripheralMic = xStreamBufferCreate(peripheralPCMBlock * 6, 1);
      peripheralCaptureLock = xSemaphoreCreateMutex();
      if (!peripheralSpeaker || !peripheralMic || !peripheralCaptureLock) {
        if (peripheralSpeaker) vStreamBufferDelete(peripheralSpeaker);
        if (peripheralMic) vStreamBufferDelete(peripheralMic);
        if (peripheralCaptureLock) vSemaphoreDelete(peripheralCaptureLock);
        peripheralSpeaker = peripheralMic = nullptr;
        peripheralCaptureLock = nullptr;
        return;
      }
      static USBAudioCard audio(peripheralSampleRate, UAC_BPS_16, UAC_SPK_MONO, UAC_MIC_MONO);
      peripheralAudio = &audio;
      audio.onData(peripheralAudioData);
      audio.onEvent(ARDUINO_USB_AUDIO_CARD_INTERFACE_ENABLE_EVENT, peripheralAudioEvent);
      break;
    }
  }
  USB.productName("ESP-TTY Peripheral");
  // Keep the descriptor identity distinct for each mode without changing VID/PID.
  String serial = WiFi.macAddress();
  serial.replace(":", "");
  serial += "-";
  serial += peripheralModes[peripheralMode];
  USB.serialNumber(serial.c_str());
  peripheralReady = USB.begin();
  if (peripheralReady && peripheralAudio) peripheralReady = peripheralAudio->begin();
}

static bool peripheralReceive(Peer &p, const uint8_t *data, size_t length) {
  if (peripheralAudioPeer != &p) return false;
  if (peripheralPlayback && peripheralMicOpen.load() && length % 2 == 0 &&
      length <= xStreamBufferSpacesAvailable(peripheralMic)) {
    xStreamBufferSend(peripheralMic, data, length, 0);
  }
  return true;
}

static void peripheralService() {
  const uint32_t now = millis();
  if (peripheralRestart && now - peripheralRestartAt >= 550) ESP.restart();
  if (peripheralHidPeer && now - peripheralHidAt >= 1500) peripheralReleaseHid();
  if (peripheralKeyDown && (!peripheralHidPeer || now - peripheralKeyAt >= 30) && tud_hid_ready()) {
    const KeyReport report{};
    if (tud_hid_report(HID_REPORT_ID_KEYBOARD, &report, sizeof report)) peripheralKeyDown = false;
  }
  if (peripheralButtons && !peripheralHidPeer && tud_hid_ready()) {
    const hid_mouse_report_t report{};
    if (tud_hid_report(HID_REPORT_ID_MOUSE, &report, sizeof report)) peripheralButtons = 0;
  }
  if (!peripheralReady || !peripheralAudio) return;
  if (peripheralAudioPeer && now - peripheralAudioPeer->last >= 30000) peripheralStopAudio();
  if (peripheralMicOpen.load()) {
    if (peripheralMicSent == peripheralMicUsed && now - peripheralMicAt >= 20) {
      peripheralMicAt = now;
      memset(peripheralMicPending, 0, sizeof peripheralMicPending);
      if (peripheralPlayback) {
        xStreamBufferReceive(peripheralMic, peripheralMicPending, sizeof peripheralMicPending, 0);
      }
      peripheralMicUsed = sizeof peripheralMicPending;
      peripheralMicSent = 0;
    }
    if (peripheralMicSent < peripheralMicUsed) {
      peripheralMicSent += peripheralAudio->write(peripheralMicPending + peripheralMicSent,
                                                  peripheralMicUsed - peripheralMicSent);
    }
  } else if (peripheralMicUsed) {
    xStreamBufferReset(peripheralMic);
    peripheralMicUsed = peripheralMicSent = 0;
  }
  if (peripheralCapture && now - peripheralCaptureAt >= 60) {
    peripheralCaptureAt = now;
    uint8_t pcm[peripheralCaptureBlock];
    const size_t length = xStreamBufferReceive(peripheralSpeaker, pcm, sizeof pcm, 0);
    if (length && !secure(*peripheralAudioPeer, 1, reinterpret_cast<const char *>(pcm), length)) {
      drop(*peripheralAudioPeer);
    }
  }
}

static bool peripheralNumber(JsonObjectConst req, const char *key, int &value, int low, int high, int fallback) {
  if (!req[key].isUnbound()) {
    if (!req[key].is<int>()) return false;
    value = req[key].as<int>();
  } else {
    value = fallback;
  }
  return value >= low && value <= high;
}

static const char *peripheralDiskCommand(Peer &p, const char *action, JsonObjectConst req, JsonObject out) {
  if (peripheralMode == PeripheralDrive) return "Eject the USB drive and select a different USB mode first";
  if (!fsOK) return "LittleFS is unavailable";
  out["size"] = peripheralDiskSize;
  if (!strcmp(action, "disk-info")) {
    if (peripheralDiskPeer) return "Wait for the disk upload to finish";
    out["chunk"] = peripheralSector;
    out["revision"] = peripheralDiskRevision;
    return peripheralCreateDisk() ? nullptr : "Could not initialize USB drive image";
  }
  if (!strcmp(action, "disk-begin")) {
    if (peripheralDiskPeer) return "A disk upload is already in progress";
    if (!req["size"].is<uint32_t>() || req["size"].as<uint32_t>() != peripheralDiskSize)
      return "The drive image must be exactly 512 KiB";
    const size_t used = LittleFS.usedBytes(), total = LittleFS.totalBytes();
    if (used > total || total - used < peripheralDiskSize + 32768) return "Not enough LittleFS space to stage the image";
    peripheralUpload = LittleFS.open(peripheralTempPath, "w");
    if (!peripheralUpload) return "Could not stage drive image";
    peripheralDiskPeer = &p;
    peripheralDiskOffset = 0;
    return nullptr;
  }
  if (!strcmp(action, "disk-abort")) {
    if (peripheralDiskPeer != &p) return "No disk upload in this session";
    peripheralClearUpload();
    return nullptr;
  }
  if (!strcmp(action, "disk-commit")) {
    if (peripheralDiskPeer != &p || peripheralDiskOffset != peripheralDiskSize) return "Upload is incomplete";
    peripheralUpload.flush();
    const bool complete = peripheralUpload.size() == peripheralDiskSize;
    peripheralUpload.close();
    const bool committed = complete && LittleFS.rename(peripheralTempPath, peripheralDiskPath);
    peripheralClearUpload();
    if (!committed) return "Could not publish new drive image";
    ++peripheralDiskRevision;
    return nullptr;
  }
  if (strcmp(action, "disk-read") && strcmp(action, "disk-write")) return "Unknown disk operation";
  if (!req["offset"].is<uint32_t>()) return "Specify the disk offset in bytes";
  const uint32_t offset = req["offset"];
  if (offset >= peripheralDiskSize || offset % peripheralSector != 0) return "Invalid disk offset";
  uint8_t bytes[peripheralSector];
  size_t length = 0;
  if (!strcmp(action, "disk-read")) {
    if (peripheralDiskPeer) return "Wait for the disk upload to finish";
    if (req["revision"] != peripheralDiskRevision) return "The drive image changed; restart the download";
    File disk = LittleFS.open(peripheralDiskPath, "r");
    if (!disk || disk.size() != peripheralDiskSize || !disk.seek(offset) ||
        disk.read(bytes, sizeof bytes) != sizeof bytes) return "Cannot read the drive image; run disk-info first";
    uint8_t data[(peripheralSector + 2) / 3 * 4 + 1];
    if (mbedtls_base64_encode(data, sizeof data, &length, bytes, sizeof bytes)) return "Could not encode disk sector";
    out["data"] = String(reinterpret_cast<const char *>(data), length);
    return nullptr;
  }
  if (peripheralDiskPeer != &p || offset != peripheralDiskOffset) return "Unexpected disk upload offset";
  const char *data = req["data"] | "";
  const size_t encoded = strlen(data);
  if (encoded != (peripheralSector + 2) / 3 * 4 ||
      mbedtls_base64_decode(bytes, sizeof bytes, &length, reinterpret_cast<const uint8_t *>(data), encoded) ||
      length != sizeof bytes) return "Invalid disk sector data";
  if (peripheralUpload.write(bytes, sizeof bytes) != sizeof bytes) {
    peripheralClearUpload();
    return "Disk write failed; the previous drive image is intact";
  }
  peripheralDiskOffset += sizeof bytes;
  return nullptr;
}

static const char *peripheralCommand(Peer &p, JsonObjectConst req, JsonObject out) {
  if (p.stage != 4) return "Room authentication required";
  const char *action = req["action"] | "status";
  if (!strcmp(action, "status")) {
    out["mode"] = peripheralModes[peripheralMode];
    out["ready"] = peripheralReady;
    out["attached"] = peripheralMode != PeripheralOff && peripheralReady && tud_mounted();
    out["restarting"] = peripheralRestart;
    if (peripheralMode == PeripheralDrive) out["mediaPresent"] = peripheralMedia.load();
    if (peripheralMode == PeripheralAudio) {
      out["sampleRate"] = peripheralSampleRate;
      out["format"] = "s16le";
      out["channels"] = 1;
      out["microphoneOpen"] = peripheralMicOpen.load();
    }
    return nullptr;
  }
  if (p.local && !cfg.locked) return "Set a room password to control USB peripherals from the setup hotspot";
  if (peripheralRestart) return "USB profile is restarting";
  if (!strcmp(action, "mode")) {
    const char *profile = req["mode"] | "";
    unsigned mode = 0;
    while (mode < sizeof peripheralModes / sizeof *peripheralModes && strcmp(profile, peripheralModes[mode])) ++mode;
    if (mode == sizeof peripheralModes / sizeof *peripheralModes) return "Use serial, hid, drive, audio, or off";
    out["mode"] = profile;
    if (mode == peripheralMode && peripheralReady && (mode != PeripheralDrive || peripheralMedia.load())) return nullptr;
    if (peripheralMode == PeripheralDrive && peripheralMedia.load() && tud_mounted())
      return "Eject the USB drive before changing its profile";
    if (peripheralDiskPeer) return "Finish or abort the disk upload first";
    if (mode == PeripheralDrive && !peripheralCreateDisk()) return "Could not initialize USB drive image";
    if (!peripheralSetMode(mode)) return "Could not save USB mode";
    out["restarting"] = true;
    return nullptr;
  }
  if (!strncmp(action, "disk-", 5)) return peripheralDiskCommand(p, action, req, out);
  if (!strcmp(action, "audio-start") || !strcmp(action, "audio-stop")) {
    if (!peripheralReady || peripheralMode != PeripheralAudio) return "Select USB audio mode first";
    if (p.local || !p.gpioClient) return "Audio requires an encrypted structured client";
    if (peripheralAudioPeer && peripheralAudioPeer != &p) return "USB audio is already in use";
    peripheralStopAudio();
    if (!strcmp(action, "audio-stop")) return nullptr;
    const char *direction = req["direction"] | "";
    peripheralCapture = !strcmp(direction, "capture") || !strcmp(direction, "duplex");
    peripheralPlayback = !strcmp(direction, "play") || !strcmp(direction, "duplex");
    if (!peripheralCapture && !peripheralPlayback) return "Use capture, play, or duplex";
    peripheralAudioPeer = &p;
    xSemaphoreTake(peripheralCaptureLock, portMAX_DELAY);
    peripheralCaptureActive = peripheralCapture;
    xSemaphoreGive(peripheralCaptureLock);
    return nullptr;
  }
  if (strcmp(action, "key") && strcmp(action, "mouse") && strcmp(action, "release")) return "Unknown USB operation";
  if (!peripheralReady || peripheralMode != PeripheralHID) return "Select USB HID mode first";
  if (peripheralHidPeer && peripheralHidPeer != &p) return "USB HID is already in use";
  if (!strcmp(action, "release")) {
    peripheralReleaseHid();
    return nullptr;
  }
  if (!tud_hid_ready()) return "USB HID host is not ready";
  if (!strcmp(action, "key")) {
    int usage, modifiers;
    if (!peripheralNumber(req, "usage", usage, 4, 231, 0) ||
        !peripheralNumber(req, "modifiers", modifiers, 0, 255, 0))
      return "Specify HID usage 4–231 and optional modifier mask 0–255";
    if (peripheralKeyDown) return "Wait for the previous key to be released";
    KeyReport report{};
    report.keys[0] = usage;
    report.modifiers = modifiers;
    if (!tud_hid_report(HID_REPORT_ID_KEYBOARD, &report, sizeof report)) return "Could not deliver key report";
    peripheralKeyDown = true;
    peripheralKeyAt = millis();
  } else {
    int x, y, wheel, buttons;
    if (!peripheralNumber(req, "x", x, -127, 127, 128) ||
        !peripheralNumber(req, "y", y, -127, 127, 128) ||
        !peripheralNumber(req, "wheel", wheel, -127, 127, 0) ||
        !peripheralNumber(req, "buttons", buttons, 0, MOUSE_ALL, 0))
      return "Specify X, Y, optional wheel (-127–127), and button mask (0–31)";
    const hid_mouse_report_t report{static_cast<uint8_t>(buttons), static_cast<int8_t>(x),
                                    static_cast<int8_t>(y), static_cast<int8_t>(wheel), 0};
    if (!tud_hid_report(HID_REPORT_ID_MOUSE, &report, sizeof report)) return "Could not deliver mouse report";
    peripheralButtons = buttons;
  }
  peripheralHidPeer = &p;
  peripheralHidAt = millis();
  return nullptr;
}

static char *gpioWord(char *&rest);

static bool peripheralTerminalNumber(JsonDocument &request, const char *field, char *&args) {
  const char *word = gpioWord(args);
  if (!*word) return true;
  char *end;
  const long value = strtol(word, &end, word[0] == '0' && (word[1] | 32) == 'x' ? 16 : 10);
  if (*end) return false;
  request[field] = value;
  return true;
}

static void peripheralTerminal(Peer &p, char *args) {
  const char *action = gpioWord(args);
  if (!strcmp(action, "help")) {
    output(p, "usb status | mode serial|hid|drive|audio|off\r\n"
              "usb key USAGE [MODIFIERS] | mouse X Y [WHEEL [BUTTONS]] | release\r\n"
              "Use esp-peripheral.mjs for drive and audio transfers.\r\n");
    return;
  }
  JsonDocument req, result;
  req["action"] = *action ? action : "status";
  bool valid = true;
  if (!strcmp(action, "mode")) req["mode"] = gpioWord(args);
  else if (!strcmp(action, "key")) {
    valid = peripheralTerminalNumber(req, "usage", args) &&
            peripheralTerminalNumber(req, "modifiers", args);
  } else if (!strcmp(action, "mouse")) {
    valid = peripheralTerminalNumber(req, "x", args) && peripheralTerminalNumber(req, "y", args) &&
            peripheralTerminalNumber(req, "wheel", args) && peripheralTerminalNumber(req, "buttons", args);
  } else if (strcmp(action, "status") && strcmp(action, "release") && *action) {
    output(p, "Use usb help for available commands.\r\n");
    return;
  }
  if (!valid || *gpioWord(args)) {
    output(p, "Invalid USB arguments. Use usb help.\r\n");
    return;
  }
  if (const char *error = peripheralCommand(p, req.as<JsonObjectConst>(), result.to<JsonObject>())) {
    output(p, error);
    if (p.id[0]) output(p, "\r\n");
    return;
  }
  String reply;
  serializeJson(result, reply);
  output(p, (reply + "\r\n").c_str());
}
