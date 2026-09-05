"""E3 CLI provisioning (cloud_api_v1.md §4.1 / §7.4 / §6.3): field-add, owner-add,
staff-token-rotate. Proves the commercial-onboarding flow writes the right DB
state + config and never persists a token plaintext (only digests)."""

from __future__ import annotations

import argparse
import base64
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from ignirelay_gateway import cli, cloudauth, cloudstore, db, keys
from ignirelay_gateway.config import GatewayConfig


def _run(command: str, config_path: Path, **kw) -> dict:
    import json
    ns = argparse.Namespace(command=command, config=str(config_path), db=None, **kw)
    buf = io.StringIO()
    with redirect_stdout(buf):
        cli._cloud_command(ns, config_path)
    return json.loads(buf.getvalue())


class CloudCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.cfgpath = Path(self._tmp.name) / "cloud_config.json"
        GatewayConfig(deployment_form="cloud",
                      db_path=str(Path(self._tmp.name) / "cloud.sqlite")
                      ).write(self.cfgpath)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _conn(self):
        cfg = GatewayConfig.load(self.cfgpath)
        return db.connect(Path(cfg.db_path))

    def test_field_add_provisions_secret_field_and_tokens(self) -> None:
        out = _run("field-add", self.cfgpath, name="Depot A", base_url=None)
        fid = out["field_id_hex"]
        self.assertEqual(out["status"], "created")
        self.assertTrue(out["staff_invite_token"])
        self.assertTrue(out["gateway_sync_token"])

        cfg = GatewayConfig.load(self.cfgpath)
        # the 32-byte secret was appended to the config and derives this fid.
        self.assertEqual(len(cfg.field_secrets_b64), 1)
        secret = base64.b64decode(cfg.field_secrets_b64[0])
        self.assertEqual(keys.derive_field_id(secret).hex(), fid)

        conn = self._conn()
        # field row exists; only token DIGESTS are stored (never plaintext).
        self.assertEqual(cloudstore.get_field(conn, fid)["name"], "Depot A")
        digest = cloudstore.staff_token_digest(conn, fid)
        self.assertTrue(cloudauth.token_matches(out["staff_invite_token"], digest))
        self.assertNotEqual(digest, out["staff_invite_token"])
        conn.close()

    def test_field_add_tag_collision_fail_fast_no_secret_in_message(self) -> None:
        import hashlib
        seen = {}
        pair = None
        for i in range(1_000_000):
            secret = hashlib.sha256(b"audit-only-field-" + str(i).encode()).digest()
            tag = hashlib.sha256(secret).digest()[:4]
            if tag in seen:
                pair = (seen[tag], secret)
                break
            seen[tag] = secret
        self.assertIsNotNone(pair)
        existing, other = pair
        cfg = GatewayConfig.load(self.cfgpath)
        cfg.field_secrets_b64.append(base64.b64encode(existing).decode())
        cfg.write(self.cfgpath)
        fid_a = keys.derive_field_id(existing).hex()
        conn = self._conn()
        cloudstore.init_cloud_schema(conn)
        cloudstore.add_field(conn, fid_a, "A", 1)
        conn.close()
        with mock.patch("ignirelay_gateway.cli.secrets.token_bytes",
                        return_value=other):
            ns = argparse.Namespace(
                command="field-add", config=str(self.cfgpath), db=None,
                name="B", base_url=None, qr_out=None)
            with self.assertRaises(SystemExit) as ctx:
                cli._cloud_command(ns, self.cfgpath)
        msg = str(ctx.exception)
        self.assertIn("field_tag collision", msg)
        self.assertNotIn(base64.b64encode(other).decode(), msg)
        self.assertNotIn(existing.hex(), msg)
        self.assertNotIn(other.hex(), msg)
        cfg2 = GatewayConfig.load(self.cfgpath)
        self.assertEqual(len(cfg2.field_secrets_b64), 1)
        conn = self._conn()
        self.assertIsNone(cloudstore.get_field(
            conn, keys.derive_field_id(other).hex()))
        self.assertIsNotNone(cloudstore.get_field(conn, fid_a))
        conn.close()

    def test_field_add_qr_payloads_with_base_url(self) -> None:
        out = _run("field-add", self.cfgpath, name="Depot B",
                   base_url="https://cloud.example.org")
        self.assertTrue(out["member_qr"].startswith("IGNI1:"))
        self.assertIn(out["member_qr"], out["staff_qr"])

    def test_owner_add_hashes_password_and_binds(self) -> None:
        fid = _run("field-add", self.cfgpath, name="F", base_url=None)["field_id_hex"]
        with mock.patch("ignirelay_gateway.cli.getpass.getpass",
                        return_value="a-strong-passphrase"):
            _run("owner-add", self.cfgpath, username="alice", field=fid,
                 role="owner")
        conn = self._conn()
        h = cloudstore.account_hash(conn, "alice")
        self.assertTrue(h.startswith("pbkdf2_sha256$600000$"))
        self.assertTrue(cloudauth.verify_password("a-strong-passphrase", h))
        self.assertEqual(cloudstore.role_for(conn, "alice", fid), "owner")
        conn.close()

    def test_staff_token_rotate_changes_digest(self) -> None:
        fid = _run("field-add", self.cfgpath, name="F", base_url=None)["field_id_hex"]
        conn = self._conn()
        d0 = cloudstore.staff_token_digest(conn, fid)
        conn.close()
        out = _run("staff-token-rotate", self.cfgpath, field=fid)
        conn = self._conn()
        d1 = cloudstore.staff_token_digest(conn, fid)
        conn.close()
        self.assertNotEqual(d0, d1)
        self.assertTrue(cloudauth.token_matches(out["staff_invite_token"], d1))

    def test_staff_rotate_writes_poster_then_commits(self) -> None:
        # Happy path with --qr-out: the poster is written AND the token rotates.
        fid = _run("field-add", self.cfgpath, name="F",
                   base_url="https://cloud.example.org")["field_id_hex"]
        conn = self._conn(); d0 = cloudstore.staff_token_digest(conn, fid); conn.close()
        with tempfile.TemporaryDirectory() as d:
            out = _run("staff-token-rotate", self.cfgpath, field=fid, qr_out=d,
                       base_url="https://cloud.example.org")
            self.assertTrue(Path(out["qr_posters"]["staff"]).exists())
        conn = self._conn(); d1 = cloudstore.staff_token_digest(conn, fid); conn.close()
        self.assertNotEqual(d0, d1)

    def test_staff_rotate_poster_write_failure_keeps_old_token(self) -> None:
        # E6-follow-up-2 必修3/#6: if the poster cannot be written, the command
        # MUST fail and the OLD staff token digest MUST be completely unchanged
        # (no dead rotation — old QR keeps working).
        fid = _run("field-add", self.cfgpath, name="F",
                   base_url="https://cloud.example.org")["field_id_hex"]
        conn = self._conn(); d0 = cloudstore.staff_token_digest(conn, fid); conn.close()
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("ignirelay_gateway.cli._write_svg_600",
                            side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    _run("staff-token-rotate", self.cfgpath, field=fid, qr_out=d,
                         base_url="https://cloud.example.org")
        conn = self._conn(); d1 = cloudstore.staff_token_digest(conn, fid); conn.close()
        self.assertEqual(d0, d1)   # unchanged — the rotation never committed

    def test_staff_rotate_refuses_archived(self) -> None:
        fid = _run("field-add", self.cfgpath, name="F", base_url=None)["field_id_hex"]
        conn = self._conn()
        for st in ("active", "closed", "archived"):
            cloudstore.set_field_status(conn, fid, st, 1)
        d0 = cloudstore.staff_token_digest(conn, fid)
        conn.close()
        with self.assertRaises(SystemExit):
            _run("staff-token-rotate", self.cfgpath, field=fid)
        conn = self._conn(); d1 = cloudstore.staff_token_digest(conn, fid); conn.close()
        self.assertEqual(d0, d1)


if __name__ == "__main__":
    unittest.main()
