# Self-host on premises

Run one Linux server with Docker and local disk. The image contains the entire dashboard, installer and both Linux agent binaries. The server uses SQLite, starts empty and runs without internet access. Keep it on a private network. It has one `admin` account using HTTP Basic authentication over TLS. Everyone with that password has full control.

## 1. Build and transfer

On a connected machine with Git, Node.js 24 LTS, npm, Go 1.22+ and Docker, use a checkout of the desired revision. Build for the server's CPU architecture.

```sh
npm ci
npm run build:onprem
docker build -t yellowbird:local dist/onprem
docker save -o yellowbird.tar yellowbird:local
sha256sum yellowbird.tar
```

Transfer `yellowbird.tar` using your approved offline process. Compare its SHA-256 with the value from the trusted build machine. On the isolated server, run `docker load -i yellowbird.tar`. Skip the save and transfer steps if you built on the server.

## 2. Prepare DNS, TLS and the login

Point two internal DNS names at the server's private IP. The examples use `console.ops.internal` and `agents.ops.internal`. Get a certificate covering **both** names from your CA. Install the CA root in the trust stores of administrator workstations and Linux agent hosts, including the system trust store used by curl and the service.

As a non-root Docker user, create a dedicated directory and substitute your certificate chain and unencrypted private key paths:

```sh
umask 077
mkdir -p "$HOME/yellowbird"
cd "$HOME/yellowbird"
mkdir secrets data
install -m 600 /path/to/fullchain.pem secrets/cert.pem
install -m 600 /path/to/private-key.pem secrets/key.pem
openssl rand -hex 32 > secrets/admin.pass
```

Store the contents of `secrets/admin.pass` in your password manager. Keep `data/` on persistent local storage. Run just one instance against this directory.

## 3. Start

Replace the example IP and names. Permit inbound HTTPS on port 443 from your management and agent networks only. Deny internet egress at the network boundary.

```sh
docker run -d --name yellowbird --restart unless-stopped --pull never \
  --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  -p 10.0.0.10:443:8443 \
  -v "$PWD/secrets:/app/secrets:ro" -v "$PWD/data:/app/data" \
  -e ADMIN_HOST=console.ops.internal -e AGENT_HOST=agents.ops.internal \
  yellowbird:local
```

Open `https://console.ops.internal` in a private browser window and sign in as `admin`. Close the private session to clear cached credentials. `https://agents.ops.internal/install.sh` should serve Bash; `/api/dashboard` on that host should return 404. Check `docker logs yellowbird` for startup errors.

Choose **Add canary** and run its command on a [prepared Linux host](dashboard.md#operator-workflow). Confirm the agent is online and its configuration has synced. Installation and upgrades download only from the internal agent hostname.

## Internal notifications

Outbound destinations are disabled by default. To use local SMTP or SIEM receivers, add these options before the image name in the start command. Use exact DNS names and put your internal CA certificate bundle in `secrets/ca.pem` if needed.

```sh
  -e ALERT_HOSTS=mail.ops.internal,siem.ops.internal \
  -e NODE_EXTRA_CA_CERTS=/app/secrets/ca.pem \
```

Recreate the container with the same mounts. Use [Destinations](dashboard.md#alert-destinations) to configure the connection and send a test. For SIEM ingestion select **HTTPS webhook → JSON alert (SIEM)**. The server checks TLS certificates for HTTPS and SMTP.

## Backups and updates

- **Back up:** stop the container with `docker stop yellowbird`. Back up all of `data/` (including SQLite files and `alert.key`) and `secrets/` to encrypted storage. Restart with `docker start yellowbird`. Keep the encryption key with its matching database.
- **Update:** back up first. Load the new image, stop and remove the old container with `docker stop yellowbird` and `docker rm yellowbird`, then repeat the start command with the existing directories. The server applies pending migrations automatically. To roll back, restore the previous image and its matching backup.
- **Rotate credentials or renew TLS:** replace the files in `secrets/` and run `docker restart yellowbird`. Generate a new password with the same OpenSSL command. Keep `data/alert.key` unchanged.
- **Verify a build:** after `npm run build:onprem`, run `bash tests/onprem.sh` on a Linux build host with Docker and OpenSSL. The test runs a real agent, the server and test notification receivers with external networking disabled.
