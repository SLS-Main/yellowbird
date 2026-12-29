"""Run against the loopback-only HTTPS preview. No root or systemd changes."""
import ftplib
import hashlib
import io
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


with socket.socket() as sock, socket.socket() as ftp_sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    ftp_sock.bind(("127.0.0.1", 0))
    ftp_port = ftp_sock.getsockname()[1]

draft = {"name": "test-" + uuid.uuid4().hex, "location": "lab", "bind_ip": "127.0.0.1",
         "hostname": "storage.example.test",
         "icmp": {"enabled": True, "threshold": 4, "window_seconds": 5, "trusted_ips": ["192.0.2.33", "2001:db8::1"]},
         "services": [{"type": "http", "port": port, "banner": "before"},
                      {"type": "ftp", "port": ftp_port, "hostname": "archive.example.test",
                       "files": [{"path": "Reports/April.csv", "content": "qty\n24\n"}]}]}
created = call("/api/canaries", "POST", draft)
key = created["id"]
resource = "/api/canaries/" + key


def probe():
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1) as r:
            return (r.headers["Server"] == draft["services"][0]["banner"] and
                    r.headers["X-Served-By"] == draft["hostname"])
    except OSError:
        return False


def delivered():
    snapshot = call("/api/dashboard")
    item = next(c for c in snapshot["canaries"] if c["id"] == key)
    if item["last_seen"] and item["applied_revision"] == "2":
        assert item["scan_coverage"] in ("connect", "syn", "syn4", "syn6")
        assert item["icmp_coverage"] in ("unavailable", "dual", "ipv4", "ipv6")
        assert item["icmp"] == draft["icmp"]
        alerts = [a for a in snapshot["alerts"] if a["agent_id"] == key]
        scans = [a for a in alerts if a["action"] == "port_scan"]
        if not scans:
            return
        assert len(scans) == 1 and scans[0]["source"] == "127.0.0.1"
        summary = scans[0]["scan"]
        assert summary["connected"] == 2 and 0 <= summary["duration_ms"] <= 10000
        assert {t["protocol"]: t["port"] for t in summary["targets"]} == {"ftp": ftp_port, "http": port}
        if not any(a["http_method"] == "GET" and a["http_status"] == 200 and
                   a["decoy_hostname"] == draft["hostname"] for a in alerts):
            return
        actions = {a["action"]: a for a in alerts if a["protocol"] == "ftp"}
        file_actions = {"metadata_query", "file_open", "file_read", "file_download", "delete_denied"}
        if (file_actions | {"directory_list", "guest_login", "directory_open", "path_missing"}) <= actions.keys():
            assert actions["directory_list"]["decoy_path"] == "/Reports"
            assert actions["path_missing"]["decoy_path"] is None
            for action in file_actions:
                assert actions[action]["decoy_path"] == "/Reports/April.csv"
                assert actions[action]["decoy_hostname"] == "archive.example.test"
                assert actions[action]["file_size"] == 7
            return actions["file_download"]


try:
    script = call("/install.sh")
    assert b"CAP_NET_RAW" in script
    assert b"Restart=always" in script and b"WantedBy=multi-user.target" in script
    call(resource + "/upgrade", "POST", expected=409)
    subprocess.run(["bash", "-n"], input=script, check=True)
    assert hashlib.sha256(script).hexdigest() in created["command"]
    arch = "ARM64" if platform.machine() == "aarch64" else "AMD64"
    digest = re.search(rb"arch=" + arch.lower().encode() + rb"; digest='([a-f0-9]+)'", script)
    sha = digest[1].decode()
    binary = call("/downloads/" + sha)
    assert hashlib.sha256(binary).hexdigest() == sha
    token = re.search(r"yb_[a-f0-9]{64}", created["command"])[0]
    replacement = call(resource + "/token", "POST")
    call("/v1/enroll", "POST", token=token, expected=401)
    token = re.search(r"yb_[a-f0-9]{64}", replacement["command"])[0]
    config = call("/v1/enroll", "POST", token=token)
    upgrade = call(resource + "/upgrade", "POST")
    assert upgrade["id"] == key and upgrade["expires"] is None
    assert "yb_" not in upgrade["command"] and key in upgrade["command"]
    assert hashlib.sha256(script).hexdigest() in upgrade["command"]
    assert call(f"/v1/agents/{key}/configuration", token=config["orchestrator"]["token"])["icmp"] == draft["icmp"]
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
        validate = [agent, "-config", cfg, "-validate", "-expect-origin", origin, "-expect-agent"]
        subprocess.run(validate + [key], check=True)
        assert subprocess.run(validate + ["another"], capture_output=True).returncode != 0
        proc = subprocess.Popen([agent, "-config", cfg])
        try:
            eventually(probe)
            draft["services"][0]["banner"] = "after"
            draft["hostname"] = "storage-2.example.test"
            call(resource, "PUT", dict(draft, revision=1))
            eventually(probe)
            with ftplib.FTP(timeout=4) as ftp:
                assert "archive.example.test" in ftp.connect("127.0.0.1", ftp_port)
                ftp.login()
                ftp.cwd("Reports")
                assert ftp.nlst() == ["April.csv"]
                assert ftp.size("April.csv") == 7
                for cmd in ("SIZE unknown.txt", "DELE April.csv"):
                    try:
                        ftp.sendcmd(cmd)
                    except ftplib.error_perm as error:
                        assert str(error).startswith("550")
                    else:
                        raise AssertionError("Unexpected success: " + cmd)
                target = io.BytesIO()
                ftp.retrbinary("RETR April.csv", target.write)
                assert target.getvalue() == b"qty\n24\n"
            alert = eventually(delivered)
            assert alert["protocol"] == "ftp" and "payload" not in alert
            assert alert["decoy_path"] == "/Reports/April.csv"
            call(f"/api/alerts/{key}/{alert['id']}", "POST")
            assert next(a for a in call("/api/dashboard")["alerts"] if a["id"] == alert["id"])["acknowledged_at"]
        finally:
            proc.terminate()
            assert proc.wait(timeout=10) == 0
finally:
    call(resource, "DELETE")
print("Enrollment, credential isolation, configuration sync, heartbeat, alert and acknowledgment passed")
