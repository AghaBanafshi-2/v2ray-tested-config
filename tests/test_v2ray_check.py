import base64
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import random_test
from v2ray_check import build_xray_config


class BuildXrayConfigTests(unittest.TestCase):
    def test_builds_vless_reality_tcp_config(self):
        profile = (
            "vless://11111111-1111-4111-8111-111111111111@example.com:443"
            "?encryption=none&security=reality&sni=front.example&fp=chrome"
            "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1234&type=tcp"
        )

        config = build_xray_config(profile, 10808)
        outbound = config["outbounds"][0]

        self.assertEqual(outbound["protocol"], "vless")
        self.assertEqual(
            outbound["streamSettings"]["realitySettings"]["publicKey"],
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        self.assertEqual(outbound["streamSettings"]["network"], "tcp")
        self.assertEqual(config["inbounds"][0]["port"], 10808)

    def test_builds_vmess_tls_config(self):
        payload = base64.urlsafe_b64encode(
            json.dumps(
                {
                    "add": "example.com",
                    "port": "443",
                    "id": "11111111-1111-4111-8111-111111111111",
                    "aid": "0",
                    "net": "ws",
                    "tls": "tls",
                    "host": "front.example",
                    "path": "/ws",
                }
            ).encode()
        ).decode().rstrip("=")

        config = build_xray_config(f"vmess://{payload}", 10809)

        self.assertEqual(config["outbounds"][0]["protocol"], "vmess")
        self.assertEqual(config["outbounds"][0]["streamSettings"]["security"], "tls")
        self.assertEqual(
            config["outbounds"][0]["streamSettings"]["wsSettings"]["path"],
            "/ws",
        )

    def test_rejects_reality_profile_without_public_key(self):
        profile = (
            "vless://11111111-1111-4111-8111-111111111111@example.com:443"
            "?security=reality&sni=front.example&type=tcp"
        )

        with self.assertRaisesRegex(ValueError, "public key"):
            build_xray_config(profile, 10808)


class RandomTestWorkflowTests(unittest.TestCase):
    def test_writes_only_configs_that_pass_the_tunnel_check(self):
        candidates = [
            "vless://11111111-1111-4111-8111-111111111111@example.com:443",
            "trojan://test-password@example.com:443",
        ]
        written = []
        with patch.object(random_test, "fetch_candidates", return_value=candidates), \
             patch.object(random_test.random, "sample", return_value=candidates), \
             patch.object(
                 random_test,
                 "test_config",
                 side_effect=[(42.0, ""), (None, "failed")],
             ), \
             patch.object(
                 random_test,
                 "write_output",
                 side_effect=lambda path, values, header: written.extend(values),
             ):
            random_test.main()

        self.assertEqual(written, [candidates[0]])

    def test_stops_without_overwriting_when_source_is_empty(self):
        with patch.object(random_test, "fetch_candidates", return_value=[]), \
             patch.object(random_test, "write_output") as write_output:
            with self.assertRaisesRegex(RuntimeError, "No config candidates"):
                random_test.main()

        write_output.assert_not_called()


class TunnelCheckTests(unittest.TestCase):
    def test_measures_http_latency_through_xray_socks_inbound(self):
        process = MagicMock()
        process.poll.return_value = None
        command_result = MagicMock(returncode=0, stdout="204 0.045\n")
        profile = "vless://11111111-1111-4111-8111-111111111111@example.com:443"

        with patch("v2ray_check._available_port", return_value=10808), \
             patch("v2ray_check._wait_for_xray", return_value=True), \
             patch("v2ray_check.subprocess.Popen", return_value=process), \
             patch("v2ray_check.subprocess.run", return_value=command_result) as run:
            latency, error = random_test.test_config(
                profile,
                test_url="https://health.example/check",
            )

        self.assertEqual(latency, 45.0)
        self.assertEqual(error, "")
        self.assertIn("--range", run.call_args.args[0])
        self.assertIn("--max-filesize", run.call_args.args[0])
        self.assertIn("https://health.example/check", run.call_args.args[0])
        process.terminate.assert_called_once()


if __name__ == "__main__":
    unittest.main()
