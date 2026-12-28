"""Offline unit tests for the pure-stdlib Python vcs_bridge adapter."""
from __future__ import annotations

import base64
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))

from vcs_bridge import (  # noqa: E402
    BridgeTransportError,
    InstallationTokenCache,
    OwnerPolicy,
    RedactedToken,
    assemble_jwt,
    base64url_encode,
    sign_rs256_openssl,
    token_needs_refresh,
)


class TestPythonAppAuthHelpers(unittest.TestCase):
    def test_base64url_and_assemble_jwt_offline(self) -> None:
        self.assertEqual(base64url_encode(b"\xfb\xef\xff"), "--__")
        signing_input = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiIxMjMifQ"
        jwt = assemble_jwt(signing_input, lambda data: b"sig:" + data[:4])
        parts = jwt.split(".")
        self.assertEqual(len(parts), 3)
        self.assertEqual(parts[0], "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9")
        self.assertNotIn("=", parts[2])

        for bad in ("invalid-no-dot", "abc=.def", "abc .def", "abc\n.def"):
            with self.assertRaises(BridgeTransportError):
                assemble_jwt(bad, lambda _: b"x")
        with self.assertRaises(BridgeTransportError):
            assemble_jwt(signing_input, lambda _: b"")

    def test_sign_rs256_openssl_with_ephemeral_key(self) -> None:
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("openssl binary not available")

        with tempfile.TemporaryDirectory() as tmp:
            priv_path = Path(tmp) / "priv.pem"
            pub_path = Path(tmp) / "pub.pem"
            sig_path = Path(tmp) / "sig.bin"
            payload_path = Path(tmp) / "payload.txt"

            subprocess.run(
                [openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(priv_path)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [openssl, "pkey", "-in", str(priv_path), "-pubout", "-out", str(pub_path)],
                check=True,
                capture_output=True,
            )
            signing_input = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjE3MDAwMDA1NDAsImlhdCI6MTY5OTk5OTk0MCwiaXNzIjoiNDI0MjQyIn0"
            jwt = sign_rs256_openssl(signing_input, priv_path.read_bytes(), openssl_bin=openssl)
            sig_b64 = jwt.split(".")[2]
            padded = sig_b64 + "=" * (-len(sig_b64) % 4)
            sig_path.write_bytes(base64.urlsafe_b64decode(padded))
            payload_path.write_bytes(signing_input.encode("ascii"))

            verify = subprocess.run(
                [openssl, "dgst", "-sha256", "-verify", str(pub_path), "-signature", str(sig_path), str(payload_path)],
                capture_output=True,
                check=False,
            )
            self.assertEqual(verify.returncode, 0, verify.stderr.decode("utf-8", errors="replace"))

    def test_installation_token_cache_expiry_and_policy(self) -> None:
        self.assertFalse(token_needs_refresh(1500, 1379, 120))
        self.assertTrue(token_needs_refresh(1500, 1380, 120))
        with self.assertRaises(BridgeTransportError):
            token_needs_refresh(100, 101, -10)

        policy = OwnerPolicy(allowlist=["anuragmanoj"], denylist=["blocked"])
        with self.assertRaises(BridgeTransportError):
            InstallationTokenCache(policy, max_entries=2, refresh_margin_secs=-10)
        cache = InstallationTokenCache(policy, max_entries=2, refresh_margin_secs=120)
        tok = RedactedToken("ghs_fake_py_token_0001")
        self.assertEqual(str(tok), "[REDACTED]")
        self.assertEqual(repr(tok), "[REDACTED]")

        with self.assertRaises(BridgeTransportError):
            cache.put(1, "blocked", tok, 2000, 1000)
        with self.assertRaises(BridgeTransportError):
            cache.put(1, "anuragmanoj", tok, 1120, 1000)

        cache.put(42, "anuragmanoj", tok, 1500, 1000)
        self.assertEqual(cache.get(42, "anuragmanoj", 1379), tok)
        self.assertIsNone(cache.get(42, "anuragmanoj", 1380))


if __name__ == "__main__":
    unittest.main()
