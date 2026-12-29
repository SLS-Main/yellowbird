#!/bin/bash
# Run the packaged server and a downloaded agent with only loopback networking.
set -euo pipefail
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj /CN=console.yb.test \
  -addext 'subjectAltName=DNS:console.yb.test,DNS:agents.yb.test,DNS:siem.yb.internal,DNS:mail.yb.internal' \
  -out "$dir/cert.pem" -keyout "$dir/key.pem"
openssl rand -hex 32 > "$dir/admin.pass"
docker build -t yellowbird:onprem-test dist/onprem
docker run --rm -i --network none --user "$(id -u):$(id -g)" --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:exec --tmpfs /app/data:mode=1777 -v "$dir:/app/secrets:ro" \
  --add-host console.yb.test:127.0.0.1 --add-host agents.yb.test:127.0.0.1 \
  --add-host siem.yb.internal:127.0.0.2 --add-host mail.yb.internal:127.0.0.3 \
  -e ADMIN_HOST=console.yb.test -e AGENT_HOST=agents.yb.test \
  -e ALERT_HOSTS=siem.yb.internal,mail.yb.internal -e NODE_EXTRA_CA_CERTS=/app/secrets/cert.pem \
  yellowbird:onprem-test node --input-type=module < tests/onprem.mjs
