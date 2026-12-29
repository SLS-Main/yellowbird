#!/usr/bin/env bash
# Rendered with the release digests and API origin by the enrollment service.
set -euo pipefail
umask 077
fail() { echo "Yellowbird: $*" >&2; exit 1; }
[[ $EUID == 0 && $(uname -s) == Linux && -d /run/systemd/system ]] || fail 'Linux with systemd and root access required'
for tool in curl sha256sum install useradd getent systemctl; do
  command -v "$tool" >/dev/null || fail "Missing $tool"
done
for path in /etc/canary /usr/local/bin/canary /etc/systemd/system/canary.service /var/lib/canary; do
  [[ ! -e $path && ! -L $path ]] || fail "Existing installation at $path; refusing to overwrite"
done
if getent passwd canary >/dev/null || getent group canary >/dev/null; then
  fail 'A canary account or group already exists'
fi
case "$(uname -m)" in
  x86_64) arch=amd64; digest='@AMD64@' ;;
  aarch64|arm64) arch=arm64; digest='@ARM64@' ;;
  *) fail 'Supported architectures: x86_64, arm64' ;;
esac
origin='@ORIGIN@'
IFS= read -r token
[[ $token =~ ^yb_[a-f0-9]{64}$ ]] || fail 'Invalid enrollment token'
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl --disable --proto '=https' --proto-redir '=https' -fsSL --max-time 120 "@DOWNLOAD@" -o "$tmp/canary"
printf '%s  %s\n' "$digest" "$tmp/canary" | sha256sum -c -
# Token and long-lived credential never appear in process arguments or URLs.
printf 'Authorization: Bearer %s\n' "$token" | curl --disable --proto '=https' -fsS --max-time 30 \
  -X POST -H @- "$origin/v1/enroll" -o "$tmp/config.json"
unset token
install -m 0755 "$tmp/canary" /usr/local/bin/canary
/usr/local/bin/canary -config "$tmp/config.json" -validate
useradd --system --user-group --home-dir /var/lib/canary --no-create-home --shell /usr/sbin/nologin canary
install -d -o root -g canary -m 0750 /etc/canary
install -o root -g canary -m 0640 "$tmp/config.json" /etc/canary/config.json
cat >"$tmp/canary.service" <<'UNIT'
@UNIT@
UNIT
install -m 0644 "$tmp/canary.service" /etc/systemd/system/canary.service
systemctl daemon-reload
systemctl enable --now canary.service
systemctl is-active --quiet canary.service || fail 'Check journalctl -u canary'
echo 'Yellowbird enrolled. Check the dashboard for the first heartbeat.'
