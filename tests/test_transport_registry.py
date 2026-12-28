"""Offline regression checks for both stock firmware sketches.

Set TTY_UPSTREAM_REGISTRY and QUICK_TUNNEL_UPSTREAM_REGISTRY to local copies
of the upstream registry JSON to check exact native-route parity at review time.
No brokers, credentials, or hardware are required.
"""
import json
import os
from pathlib import Path
import subprocess
import shutil
import tempfile
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from configure import configure, configure_board_map, firmware_routes


class TransportRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = json.loads((ROOT / "providers.production.json").read_text())
        cls.routes = firmware_routes(cls.registry)
        cls.sketches = {
            name: (ROOT / name).read_text()
            for name in ("node.ino", "peripheral.ino")
        }

    def test_stock_independent_carriers(self):
        self.assertIs(self.registry["legacyRelay"], False)
        self.assertEqual(
            sorted(kind for kind, *_ in self.routes),
            ["MQTT_ROUTE", "MQTT_ROUTE", "NATS_ROUTE", "NOSTR_ROUTE", "NOSTR_ROUTE"],
        )
        self.assertFalse(any("pointblankllc.com" in host for _, host, *_ in self.routes))
        # The firmware generator is the single source of route formatting.
        for name, sketch in self.sketches.items():
            with self.subTest(sketch=name):
                self.assertEqual(configure(sketch, self.routes), sketch)
                self.assertNotIn("tty.pointblankllc.com", sketch)

    def test_upstream_parity_when_snapshots_provided(self):
        for env in ("TTY_UPSTREAM_REGISTRY", "QUICK_TUNNEL_UPSTREAM_REGISTRY"):
            with self.subTest(registry=env):
                if not os.getenv(env):
                    continue
                registry = json.loads(Path(os.environ[env]).read_text())
                self.assertEqual(firmware_routes(registry), self.routes)
                self.assertIs(registry.get("legacyRelay"), False)

    def test_all_native_families_and_optional_compile_flags(self):
        routes = firmware_routes({"routes": [
            {"type": "mqtt", "url": "wss://mqtt.example.net/mqtt"},
            {"type": "nats", "url": "wss://nats.example.net/"},
            {"type": "nostr", "url": "wss://nostr.example.net/"},
            {"type": "stomp", "url": "wss://stomp.example.net/ws"},
            {"type": "centrifugo", "url": "wss://centrifugo.example.net/connection/websocket"},
            {"type": "https", "url": "https://mailbox.example.net/"},
            {"type": "sse", "url": "https://sse.example.net/mesh"},
            {"type": "relay", "url": "wss://relay.example.net/"},
        ]})
        self.assertEqual(len(routes), 8)
        self.assertEqual(sum(kind == "HTTP_ROUTE" for kind, *_ in routes), 2)
        for name, sketch in self.sketches.items():
            with self.subTest(sketch=name):
                built = configure(sketch, routes)
                self.assertIn("#define TTY_TEXT 1", built)
                self.assertIn("#define TTY_HTTP 1", built)
                self.assertEqual(configure(built, self.routes), sketch)
                for kind, host, port, path in routes:
                    self.assertIn(f'{{{kind},"{host}",{port},"{path}"}}', built)

    def test_nostr_and_carrier_recovery_parity(self):
        for name, sketch in self.sketches.items():
            with self.subTest(sketch=name):
                self.assertIn(r'\"limit\":1,\"since\":', sketch)
                self.assertNotIn(r'\"limit\":0,\"since\":', sketch)
                self.assertIn('routeCacheId="";\n  routeIndex=0;', sketch)
                self.assertIn("else if(cmd=='r')", sketch)

    def test_pin_map_generation_uses_the_local_variant(self):
        variant = """
        static const uint8_t D0 = 0;
        static const uint8_t D2 = 2;
        static const uint8_t D10 = 18;
        static const uint8_t A0 = D0;
        static const uint8_t LED_BUILTIN = 15;
        #define LED_BUILTIN LED_BUILTIN
        """
        for name, sketch in self.sketches.items():
            with self.subTest(sketch=name):
                logical = configure_board_map(sketch, variant)
                self.assertIn('static_assert(D10==18,', logical)
                self.assertIn('{{D0,"D0"},{D10,"D10"}}', logical)
                self.assertNotIn("static_assert(A0==", logical)
                physical = configure_board_map(sketch, variant, {
                    "top": "USB-C",
                    "left": ["D0", "D2"],
                    "right": ["5V", "D10"],
                    "extras": ["LED"],
                })
                self.assertIn('{{D0,"D0"},{-1,"5V"}}', physical)
                self.assertIn('generatedMap={"USB-C",generatedRows,2,generatedExtras,1}', physical)
                with self.assertRaisesRegex(ValueError, "D99"):
                    configure_board_map(sketch, variant, {"left": ["D99"]})

    @unittest.skipUnless(shutil.which("node"), "Node.js not installed")
    def test_peripheral_cli_uses_matching_registry_and_honors_override(self):
        # Mock only the upstream CLI adapter; do not connect to any devices.
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            scripts = folder / "scripts"
            scripts.mkdir()
            (scripts / "esp-gpio.mjs").write_text(
                "export async function espOptions(env) { return {path:env.ESP_TTY_ROUTES_FILE}; }\n"
                "export class EspGpio { constructor(options) { this.options = options; } "
                "async request() { return {registry:this.options.path}; } close() {} }\n"
            )
            env = dict(os.environ, TTY_REPO=str(folder))
            env.pop("ESP_TTY_ROUTES_FILE", None)
            args = ["node", str(ROOT / "esp-peripheral.mjs"), "status"]
            default = subprocess.check_output(args, env=env, text=True)
            self.assertEqual(json.loads(default)["registry"], str(ROOT / "providers.production.json"))
            env["ESP_TTY_ROUTES_FILE"] = str(folder / "custom.json")
            custom = subprocess.check_output(args, env=env, text=True)
            self.assertEqual(json.loads(custom)["registry"], env["ESP_TTY_ROUTES_FILE"])

    def test_peripheral_regeneration(self):
        subprocess.run(
            [sys.executable, str(ROOT / "build_peripheral.py"), "--check"],
            cwd=ROOT,
            check=True,
        )


if __name__ == "__main__":
    unittest.main()
