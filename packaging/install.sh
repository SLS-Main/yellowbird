#!/usr/bin/env bash
# One verified installer for initial enrollment and in-place upgrades.
set -euo pipefail
umask 077
fail() { echo "Yellowbird: $*" >&2; exit 1; }
[[ $EUID == 0 && $(uname -s) == Linux && -d /run/systemd/system ]] || fail 'Linux with systemd and root access required'
for tool in curl sha256sum install getent systemctl flock stat; do
  command -v "$tool" >/dev/null || fail "Missing $tool"
done
exec 9>/run/yellowbird-install.lock
flock -n 9 || fail 'Another installation is running'
case "$(uname -m)" in
  x86_64) arch=amd64; digest='@AMD64@' ;;
  aarch64|arm64) arch=arm64; digest='@ARM64@' ;;
  *) fail 'Supported architectures: x86_64, arm64' ;;
esac
origin='@ORIGIN@'
agent=${1:-}
[[ $agent =~ ^[a-zA-Z0-9_-]+$ ]] || fail 'Copy a current command from the dashboard'
bin=/usr/local/bin/canary
config=/etc/canary/config.json
unit=/etc/systemd/system/canary.service
service=canary.service
upgrade=false
for path in /etc/canary "$config" "$bin" "$unit" /var/lib/canary; do
  [[ ! -L $path ]] || fail "Refusing symlink at $path"
  if [[ -e $path ]]; then upgrade=true; fi
done

if $upgrade; then
  [[ -f $config && -f $bin && -x $bin && -f $unit && -d /var/lib/canary ]] ||
    fail 'Incomplete installation; inspect existing Canary files before retrying'
  getent passwd canary >/dev/null && getent group canary >/dev/null && [[ $(id -u canary) != 0 ]] ||
    fail 'Missing or invalid canary service account'
  for path in /etc/canary "$config" "$bin" "$unit"; do
    [[ $(stat -c %u "$path") == 0 ]] && (( (8#$(stat -c %a "$path") & 022) == 0 )) ||
      fail "Expected a root-owned path without group or public write access: $path"
  done
else
  command -v useradd >/dev/null || fail 'Missing useradd'
  if getent passwd canary >/dev/null || getent group canary >/dev/null; then
    fail 'A canary account or group already exists'
  fi
  IFS= read -r token || fail 'No existing agent found. Use Add canary for a new installation.'
  [[ $token =~ ^yb_[a-f0-9]{64}$ ]] || fail 'Invalid enrollment token'
fi

# Stage and back up on the destination filesystems so each rename is atomic.
tmp=$(mktemp -d /usr/local/bin/.yellowbird.XXXXXXXX)
units=
rollback=false
cleanup() {
  local status=$? failed=false
  trap - EXIT
  trap '' HUP INT TERM
  set +e
  if $rollback; then
    echo 'Yellowbird: upgrade failed; restoring previous binary and service' >&2
    mv -fT "$tmp/previous" "$bin" || failed=true
    mv -fT "$units/previous" "$unit" || failed=true
    systemctl daemon-reload || failed=true
    if [[ $enabled == disabled ]]; then systemctl disable "$service" || failed=true; fi
    if [[ $state == active ]]; then
      systemctl restart "$service" && systemctl is-active --quiet "$service" || failed=true
    else
      systemctl stop "$service" || failed=true
    fi
    if $failed; then
      echo "Yellowbird: check journalctl -u canary and recovery files in $tmp and $units" >&2
      exit 1
    fi
  fi
  rm -rf "$tmp"
  if [[ -n $units ]]; then rm -rf "$units"; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
units=$(mktemp -d /etc/systemd/system/.yellowbird.XXXXXXXX)
cat >"$units/canary.service" <<'UNIT'
@UNIT@
UNIT
chmod 0644 "$units/canary.service"
if $upgrade; then
  # Allow earlier bundled units, ignoring trailing newlines. Keep local
  # hardening in systemd drop-ins; never replace a locally edited base unit.
  if [[ $(<"$unit") != "$(<"$units/canary.service")" ]]; then
    prior=$(printf '%s\n' "$(<"$unit")" | sha256sum)
    case ${prior%% *} in
      7f41ae4e3b324cdec00b59cce21338a3794a3bbd016aae76713d03b5ac784dbd|\
      44124d90f49c5be5a10cc2bab87d23b120bc0a1b3249bcde5ca3315ac7adb351|\
      85b2360ea6d45b26a9f9bd2e8598e956bdbf49491522a17e4e2f8491ff31ff3c) ;;
      *) fail 'Custom canary.service found. Review changes and move overrides to a systemd drop-in first.' ;;
    esac
  fi
  state=$(systemctl show -p ActiveState --value "$service")
  enabled=$(systemctl is-enabled "$service" || true)
  [[ $state == active || $state == inactive || $state == failed ]] || fail 'Service is changing state; try again later'
  [[ $enabled == enabled || $enabled == disabled ]] || fail 'Expected a standard enabled or disabled canary.service'
fi

curl --disable --proto '=https' --proto-redir '=https' -fsSL --max-time 120 "@DOWNLOAD@" -o "$tmp/canary"
printf '%s  %s\n' "$digest" "$tmp/canary" | sha256sum -c -
chmod 0755 "$tmp/canary"
if $upgrade; then
  # Do not read or exchange an enrollment token on a configured host.
  "$tmp/canary" -config "$config" -validate -expect-agent "$agent" -expect-origin "$origin"
  installed=$(sha256sum "$bin")
  if [[ ${installed%% *} == "$digest" && $(<"$unit") == "$(<"$units/canary.service")" &&
        $enabled == enabled && $state == active ]]; then
    echo 'Yellowbird is already current, running and enabled at boot.'
    exit 0
  fi
  cp -p "$bin" "$tmp/previous"
  cp -p "$unit" "$units/previous"
  rollback=true
else
  # Credentials never appear in process arguments or URLs.
  printf 'Authorization: Bearer %s\n' "$token" | curl --disable --proto '=https' -fsS --max-time 30 \
    -X POST -H @- "$origin/v1/enroll" -o "$tmp/config.json"
  unset token
  "$tmp/canary" -config "$tmp/config.json" -validate
  useradd --system --user-group --home-dir /var/lib/canary --no-create-home --shell /usr/sbin/nologin canary
  install -d -o root -g canary -m 0750 /etc/canary
  install -o root -g canary -m 0640 "$tmp/config.json" "$config"
fi
mv -fT "$tmp/canary" "$bin"
mv -fT "$units/canary.service" "$unit"
systemctl daemon-reload
systemctl enable "$service"
systemctl restart "$service"
# Type=simple reports success before the agent has loaded its configuration.
# Check again before RestartSec can conceal an immediate failure.
sleep 2
systemctl is-active --quiet "$service" || fail 'Check journalctl -u canary'
[[ $(systemctl is-enabled "$service") == enabled ]] || fail 'Service is not enabled at boot'
rollback=false
if $upgrade; then
  echo 'Yellowbird upgraded in place. Existing identity, configuration and queued events preserved.'
else
  echo 'Yellowbird enrolled. Check the dashboard for the first heartbeat.'
fi
echo 'canary.service is running and enabled at boot.'
