"""Run against the loopback-only HTTPS preview. No root or systemd changes."""
import hashlib
import json
import pathlib
import platform
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid


origin = "https://127.0.0.1:8887"
ca = pathlib.Path(sys.argv[1]).resolve()
context = ssl.create_default_context(cafile=str(ca))


def call(path, method="GET", data=None, token=None, expected=200):
    headers = {"Origin": origin, "X-Yellowbird": "1", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(origin + path, method=method, headers=headers,
                                 data=None if data is None else json.dumps(data).encode())
    try:
        resp = urllib.request.urlopen(req, context=context, timeout=10)
    except urllib.error.HTTPError as error:
        resp = error
    with resp:
        assert resp.status == expected, (path, resp.status)
        raw = resp.read()
        return json.loads(raw) if raw and resp.headers.get_content_type() == "application/json" else raw


def eventually(check):
    end = time.monotonic() + 15
    while time.monotonic() < end:
        if value := check():
            return value
        time.sleep(.25)
    raise AssertionError("Condition not met: " + check.__name__)


with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

draft = {"name": "test-" + uuid.uuid4().hex, "location": "lab", "bind_ip": "127.0.0.1",
         "services": [{"type": "http", "port": port, "banner": "before"}]}
created = call("/api/canaries", "POST", draft)
key = created["id"]
resource = "/api/canaries/" + key


def probe():
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1) as r:
            return r.headers["Server"] == draft["services"][0]["banner"]
    except OSError:
        return False


def delivered():
    snapshot = call("/api/dashboard")
    item = next(c for c in snapshot["canaries"] if c["id"] == key)
    if item["last_seen"] and item["applied_revision"] == "2":
        return next((a for a in snapshot["alerts"] if a["agent_id"] == key), None)


try:
    script = call("/install.sh")
    subprocess.run(["bash", "-n"], input=script, check=True)
    assert hashlib.sha256(script).hexdigest() in created["command"]
    arch = "ARM64" if platform.machine() == "aarch64" else "AMD64"
    digest = re.search(rb"digest='([a-f0-9]+)'", script) if arch == "AMD64" else re.search(rb"arm64\) digest='([a-f0-9]+)'", script)
    sha = digest[1].decode()
    binary = call("/downloads/" + sha)
    assert hashlib.sha256(binary).hexdigest() == sha
    token = re.search(r"yb_[a-f0-9]{64}", created["command"])[0]
    replacement = call(resource + "/token", "POST")
    call("/v1/enroll", "POST", token=token, expected=401)
    token = re.search(r"yb_[a-f0-9]{64}", replacement["command"])[0]
    config = call("/v1/enroll", "POST", token=token)
    call("/v1/enroll", "POST", token=token, expected=401)
    call("/v1/agents/another/configuration", token=config["orchestrator"]["token"], expected=401)
    with tempfile.TemporaryDirectory() as d:
        agent = pathlib.Path(d) / "canary"
        agent.write_bytes(binary)
        agent.chmod(0o700)
        config["agent"]["data_dir"] = d
        config["orchestrator"].update(ca_file=str(ca), heartbeat_interval="1s", config_poll_interval="1s")
        cfg = pathlib.Path(d) / "config.json"
        cfg.write_text(json.dumps(config))
        proc = subprocess.Popen([agent, "-config", cfg])
        try:
            eventually(probe)
            draft["services"][0]["banner"] = "after"
            call(resource, "PUT", dict(draft, revision=1))
            eventually(probe)
            alert = eventually(delivered)
            assert alert["protocol"] == "http" and "payload" not in alert
            call(f"/api/alerts/{key}/{alert['id']}", "POST")
            assert next(a for a in call("/api/dashboard")["alerts"] if a["id"] == alert["id"])["acknowledged_at"]
        finally:
            proc.terminate()
            assert proc.wait(timeout=10) == 0
finally:
    call(resource, "DELETE")
print("Enrollment, credential isolation, configuration sync, heartbeat, alert and acknowledgment passed")
