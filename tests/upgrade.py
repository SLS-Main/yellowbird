"""Exercise the production Bash upgrade path in a temporary tree without root."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def executable(path, contents):
    path.write_text("#!/bin/bash\nset -eu\n" + contents)
    path.chmod(0o755)


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    for folder in ("run/systemd/system", "etc/canary", "usr/local/bin", "etc/systemd/system", "var/lib/canary"):
        (root / folder).mkdir(parents=True)
    agent = Path("bin/canary").resolve()
    digest = hashlib.sha256(agent.read_bytes()).hexdigest()
    unit = Path("packaging/systemd/canary.service").read_text()
    script = Path("packaging/install.sh").read_text()
    for path in ("/usr/local/bin", "/etc/systemd/system", "/etc/canary", "/var/lib/canary", "/run/"):
        script = script.replace(path, str(root) + path)
    script = script.replace("$EUID == 0", "1 == 1").replace("@UNIT@", unit)
    script = script.replace("@ORIGIN@", "https://agents.example.test").replace("@DOWNLOAD@", "download")
    script = script.replace("@AMD64@", digest).replace("@ARM64@", digest)
    (root / "install").write_text(script)
    # Only the service manager, account lookup and network are simulated.
    executable(root / "stat", 'if [[ $2 == %u ]]; then echo 0; else /usr/bin/stat "$@"; fi\n')
    executable(root / "id", "echo 999\n")
    executable(root / "getent", "exit 0\n")
    executable(root / "useradd", "exit 1\n")
    executable(root / "sleep", "exit 0\n")
    executable(root / "curl", '[[ "$*" == *download* && "$*" != *enroll* ]]\ncp "$BINARY" "${!#}"\n')
    executable(root / "systemctl", """
echo "$1" >> calls
case "$1" in
  show) cat state ;;
  is-enabled) cat enabled ;;
  enable) echo enabled >enabled ;;
  disable) echo disabled >enabled ;;
  stop) echo inactive >state ;;
  daemon-reload) ;;
  restart)
    if [[ -f fail-start ]]; then rm fail-start; exit 1; fi
    echo active >state ;;
  is-active) grep -qx active state ;;
  *) exit 1 ;;
esac
""")
    config = root / "etc/canary/config.json"
    bootstrap = json.dumps({"agent": {"id": "lab"}, "orchestrator": {
        "url": "https://agents.example.test", "token": "secret"}})
    config.write_text(bootstrap)
    queue = root / "var/lib/canary/queued"
    queue.write_text("pending")
    service = root / "etc/systemd/system/canary.service"
    service.write_text(unit)
    binary = root / "usr/local/bin/canary"
    executable(binary, "exit 1\n")
    old = binary.read_bytes()
    (root / "state").write_text("inactive\n")
    (root / "enabled").write_text("disabled\n")

    def run(agent_id="lab", success=True, download=agent):
        result = subprocess.run(["bash", "install", agent_id], cwd=root, input="", text=True,
                                capture_output=True, env={"PATH": f"{root}:/usr/bin:/bin", "BINARY": str(download)})
        assert (result.returncode == 0) == success, (result.stdout, result.stderr)
        assert "secret" not in result.stdout + result.stderr
        assert config.read_text() == bootstrap and queue.read_text() == "pending"
        assert not list(root.rglob(".yellowbird.*"))

    run("wrong", success=False)
    run(success=False, download=binary)
    service.write_text("# custom\n" + unit)
    run(success=False)
    assert service.read_text().startswith("# custom")
    service.write_text(unit)
    (root / "fail-start").touch()
    run(success=False)
    assert binary.read_bytes() == old and service.read_text() == unit
    assert (root / "enabled").read_text().strip() == "disabled"
    assert (root / "state").read_text().strip() == "inactive"
    run()
    assert binary.read_bytes() == agent.read_bytes()
    assert (root / "enabled").read_text().strip() == "enabled"
    assert (root / "state").read_text().strip() == "active"
    (root / "calls").write_text("")
    run()
    assert "restart" not in (root / "calls").read_text()
    (root / "state").write_text("inactive\n")
    (root / "enabled").write_text("disabled\n")
    run()
    assert (root / "enabled").read_text().strip() == "enabled"
    assert (root / "state").read_text().strip() == "active"
    print("Upgrade validation, rollback, identity preservation, boot enablement and startup repair passed")
