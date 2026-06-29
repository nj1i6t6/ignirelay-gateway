"""C4 — live end-to-end pipeline (lab real stack -> gateway -> API).

Proves the *live* path is real, not batched or DB-seeded:

    lab e2e_real_stack --live-out <jsonl>     (two real C node exes + LoRa hub)
        │  appends each on-air frame the instant it is tapped
        ▼
    gateway ingest --follow <jsonl>           (tails the file, real B4 verify)
        │  upserts canonical events into the SAME sqlite the API reads
        ▼
    uvicorn ignirelay_gateway.api:app         (real HTTP server)
        ▲  polled over HTTP for /api/sos/active

Asserts the SOS becomes visible at the API within 5 s of the frame being
appended to the feed (wall-clock timestamps subtracted), and that presence and
nodes endpoints carry data. A legitimate HEARTBEAT corpus frame is injected via
the SAME follow-ingest feed (NOT a direct DB write) because the e2e scenario's
real node runtime does not emit HEARTBEAT.

Skipped (not faked) when the field-node bsim executable is unavailable: this
gate runs in WSL with IGNIRELAY_NODE_EXE set to the bsim zephyr.exe, exactly
like the B7/B8 real-stack gates.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

import _corpus
from ignirelay_gateway import wire

TOKEN = "test-admin-token-do-not-ship"  # TEST-ONLY
AUTH = {"Authorization": f"Bearer {TOKEN}"}
LATENCY_BUDGET_S = 5.0          # MASTER §7 C4 — do NOT raise this
HEARTBEAT_FRAME = "heartbeat_flags00_ttl1"

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _lab_dir() -> Path:
    return Path(os.environ.get(
        "IGNIRELAY_LAB_DIR", _REPO_ROOT.parent / "ignirelay-lab"))


def _node_exe_available() -> bool:
    env = os.environ.get("IGNIRELAY_NODE_EXE")
    if env and Path(env).is_file():
        return True
    build = os.environ.get("IGNIRELAY_FIELD_NODE_BUILD")
    if build and list(Path(build).glob("**/zephyr/zephyr.exe")):
        return True
    return False


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _http_json(url: str, timeout: float = 2.0):
    req = urllib.request.Request(url, headers=AUTH)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, json.loads(r.read().decode())


@unittest.skipUnless(_node_exe_available() and _lab_dir().exists(),
                     "C4 live test needs the field-node bsim zephyr.exe "
                     "(set IGNIRELAY_NODE_EXE) and the ignirelay-lab repo")
class LivePipelineTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.db_path = self.tmp / "gw.sqlite"
        self.feed_path = self.tmp / "live_feed.jsonl"
        self.cfg_path = self.tmp / "gateway_config.test.json"
        self.feed_path.write_text("", encoding="utf-8")  # so follow can open it
        self.cfg_path.write_text(json.dumps({
            "field_secrets_b64": [_corpus.test_field_secret_b64()],
            "admin_token": TOKEN,
            "db_path": str(self.db_path),
        }), encoding="utf-8")
        self.port = _free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.procs: list[subprocess.Popen] = []
        # tailer state: SOS event_id -> wall-clock time first seen in the feed.
        self._field = _corpus.test_field()
        self._sos_seen_at: dict[str, float] = {}
        self._stop = threading.Event()
        self._tailer: threading.Thread | None = None

    def tearDown(self) -> None:
        self._stop.set()
        if self._tailer is not None:
            self._tailer.join(timeout=3)
        for p in reversed(self.procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=3)
        shutil.rmtree(self.tmp, ignore_errors=True)

    # -- subprocess launchers --------------------------------------------------
    def _env(self, extra_pythonpath: Path) -> dict:
        env = dict(os.environ)
        env["IGNIRELAY_GATEWAY_CONFIG"] = str(self.cfg_path)
        env["PYTHONPATH"] = str(extra_pythonpath) + os.pathsep + \
            env.get("PYTHONPATH", "")
        return env

    def _start_api(self) -> None:
        p = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "ignirelay_gateway.api:app",
             "--host", "127.0.0.1", "--port", str(self.port)],
            cwd=str(_REPO_ROOT), env=self._env(_REPO_ROOT),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        deadline = time.time() + 25
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(self.base + "/api/health", timeout=1):
                    return
            except Exception:
                if p.poll() is not None:
                    self.fail("uvicorn exited before becoming ready")
                time.sleep(0.25)
        self.fail("API server did not become ready in time")

    def _start_follow(self) -> None:
        p = subprocess.Popen(
            [sys.executable, "-m", "ignirelay_gateway.cli",
             "--db", str(self.db_path), "--config", str(self.cfg_path),
             "ingest", "--follow", str(self.feed_path), "--idle-timeout", "25"],
            cwd=str(_REPO_ROOT), env=self._env(_REPO_ROOT),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)

    def _start_producer(self) -> None:
        # cwd = the temp dir (native fs) so the node's logs/ + .out files are not
        # on a slow mount; PYTHONPATH makes ignirelay_lab importable regardless,
        # and corpus_fixtures resolves the App vectors via its own module path.
        lab = _lab_dir()
        p = subprocess.Popen(
            [sys.executable, "-m", "ignirelay_lab.e2e_real_stack",
             "--live-out", str(self.feed_path), "--name", "c4_live",
             "--pump-s", "10"],
            cwd=str(self.tmp), env=self._env(lab),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)

    def _append_heartbeat(self) -> None:
        # A real corpus HEARTBEAT frame through the SAME follow feed (not a DB
        # seed) so /api/nodes has data — the e2e node runtime emits no HEARTBEAT.
        rec = {"frame_hex": _corpus.frame_by_name(HEARTBEAT_FRAME)["frame_hex"],
               "last_hop_node_id": "NodeB", "observed_at_ms": 1}
        with self.feed_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
            fh.flush()

    # -- feed tailer: timestamp when each SOS frame first appears --------------
    def _tail_feed(self) -> None:
        pos = 0
        buf = ""
        while not self._stop.is_set():
            chunk = ""
            if self.feed_path.exists():
                with self.feed_path.open("r", encoding="utf-8") as fh:
                    fh.seek(pos)
                    chunk = fh.read()
                    pos = fh.tell()
            if chunk:
                buf += chunk
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    self._note_if_sos(line)
            else:
                time.sleep(0.05)

    def _note_if_sos(self, line: str) -> None:
        try:
            rec = json.loads(line)
            frame = bytes.fromhex(rec["frame_hex"])
        except (ValueError, KeyError):
            return
        res = wire.verify_lora_frame(frame, lora_mac_key=self._field.lora_mac_key,
                                     local_est_ms=None, seen_event_ids=None)
        if res.reason is not None or res.parsed is None:
            return
        if res.parsed.ptype != wire.PTYPE_EVENT:
            return
        if wire.event_type_label(res.parsed.event_type) != "SOS":
            return
        eid = res.parsed.event_id.hex()
        self._sos_seen_at.setdefault(eid, time.time())

    # -- the test --------------------------------------------------------------
    def test_sos_visible_within_5s(self) -> None:
        self._start_api()
        self._start_follow()
        self._tailer = threading.Thread(target=self._tail_feed, daemon=True)
        self._tailer.start()
        self._append_heartbeat()
        self._start_producer()

        # Poll the live HTTP API until an SOS is visible (real node startup +
        # pump can take a while; the *latency* we assert is feed->API, not boot).
        sos_eid = None
        t_visible = None
        deadline = time.time() + 75
        while time.time() < deadline:
            try:
                status, body = _http_json(self.base + "/api/sos/active")
            except Exception:
                time.sleep(0.1)
                continue
            if status == 200 and body["total"] >= 1:
                sos_eid = body["active"][0]["event_id"]
                t_visible = time.time()
                break
            time.sleep(0.1)

        self.assertIsNotNone(sos_eid, "SOS never became visible at /api/sos/active")
        # The tailer recorded when this SOS frame hit the feed.
        t_append = self._sos_seen_at.get(sos_eid)
        self.assertIsNotNone(
            t_append, "SOS frame was not observed in the live feed by the tailer")
        latency_ms = (t_visible - t_append) * 1000.0
        print(f"\n[C4] SOS feed->API latency_ms={latency_ms:.1f} "
              f"(budget {LATENCY_BUDGET_S*1000:.0f} ms) event_id={sos_eid}")
        self.assertLessEqual(latency_ms / 1000.0, LATENCY_BUDGET_S,
                             f"SOS visible latency {latency_ms:.0f}ms exceeds "
                             f"{LATENCY_BUDGET_S*1000:.0f}ms budget")

        # presence + nodes endpoints carry data (poll briefly — same feed path).
        self.assertTrue(self._wait_total("/api/presence", "presence"),
                        "/api/presence had no rows")
        self.assertTrue(self._wait_total("/api/nodes", "nodes"),
                        "/api/nodes had no rows")

    def _wait_total(self, path: str, key: str, timeout: float = 15.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                status, body = _http_json(self.base + path)
                if status == 200 and body.get("total", 0) >= 1:
                    return True
            except Exception:
                pass
            time.sleep(0.2)
        return False


if __name__ == "__main__":
    unittest.main()
