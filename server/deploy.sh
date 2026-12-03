#!/usr/bin/env bash
# Deploys the Pilotflame server to a Debian/Ubuntu machine (e.g. a Proxmox LXC) over SSH.
# Run it on your computer from anywhere:  ./server/deploy.sh
# Asks for the IP, the root password and the few settings, installs Docker if needed,
# copies this folder to /opt/pilotflame and runs setup.sh there.
set -euo pipefail
cd "$(dirname "$0")"

ask() { local v; read -r -p "$1${2:+ [$2]}: " v; printf '%s' "${v:-${2:-}}"; }

echo "Pilotflame server deploy"
echo
IP=$(ask "IP address of the LXC/server")
[ -n "$IP" ] || { echo "No IP given."; exit 1; }
read -r -s -p "Root password (leave empty to use your SSH key): " PW; echo

DIR=/opt/pilotflame
SOCK=$(mktemp -u /tmp/gh-deploy.XXXXXX)
ASKPASS=$(mktemp /tmp/gh-askpass.XXXXXX)
cleanup() { ssh -o ControlPath="$SOCK" -O exit "root@$IP" >/dev/null 2>&1 || true; rm -f "$ASKPASS"; }
trap cleanup EXIT

# the password goes to ssh through SSH_ASKPASS, never on a command line
chmod 700 "$ASKPASS"
printf '#!/bin/sh\nprintf "%%s\\n" "$GH_DEPLOY_PW"\n' > "$ASKPASS"
export GH_DEPLOY_PW="$PW"
SSH=(ssh -p "${GH_SSH_PORT:-22}" -o ControlMaster=auto -o ControlPath="$SOCK" -o ControlPersist=120
     -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10)  # GH_SSH_PORT: other SSH port
if [ -n "$PW" ]; then
  export SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force DISPLAY=:0
  SSH+=(-o PreferredAuthentications=keyboard-interactive,password -o PubkeyAuthentication=no)
fi
r() { "${SSH[@]}" "root@$IP" "$@" </dev/null; }   # never eats the answers typed later
rin() { "${SSH[@]}" "root@$IP" "$@"; }          # passes stdin through

echo "Connecting to root@$IP ..."
if ! r true; then
  echo
  echo "Could not log in as root. On the LXC, either add your SSH key to /root/.ssh/authorized_keys"
  echo "or allow password login: set 'PermitRootLogin yes' in /etc/ssh/sshd_config, then 'systemctl restart ssh'."
  exit 1
fi
unset GH_DEPLOY_PW PW

# --- settings (kept if the server was deployed before) -----------------------
if r "test -f $DIR/.env"; then
  echo "Existing installation found in $DIR: keeping its settings and password."
  NEW_ENV=""
else
  echo
  DOMAIN=$(ask "Domain for Pilotflame (e.g. flame.example.com)")
  [ -n "$DOMAIN" ] || { echo "No domain given."; exit 1; }
  echo
  echo "How is the server reached from the internet?"
  echo "  1) Own server with open ports 80, 443, 8883 (Let's Encrypt)"
  echo "  2) Cloudflare Tunnel, cloudflared runs on this LXC (needs a tunnel token)"
  echo "  3) Cloudflare Tunnel that already runs on another machine"
  MODE=$(ask "Choose 1, 2 or 3" 3)
  EMAIL=""; TOKEN=""; TUNNEL=""
  case "$MODE" in
    1) EMAIL=$(ask "E-mail for Let's Encrypt") ;;
    2) read -r -s -p "Cloudflare Tunnel token: " TOKEN; echo ;;
    3) TUNNEL=external ;;
    *) echo "Please choose 1, 2 or 3."; exit 1 ;;
  esac
  NEW_ENV=$(printf 'GH_DOMAIN=%s\nGH_EMAIL=%s\nCF_TUNNEL_TOKEN=%s\nGH_TUNNEL=%s\n' "$DOMAIN" "$EMAIL" "$TOKEN" "$TUNNEL")
fi

# --- Docker -----------------------------------------------------------------
echo
echo "Checking Docker ..."
r 'set -e
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "Installing Docker (takes a minute) ..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq curl ca-certificates openssl >/dev/null
  curl -fsSL https://get.docker.com | sh >/dev/null
fi
command -v qrencode >/dev/null 2>&1 || { DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qrencode >/dev/null 2>&1 || true; }
command -v openssl >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssl >/dev/null
if ! docker run --rm hello-world >/dev/null 2>&1; then
  echo "Docker is installed but cannot start containers."
  echo "On Proxmox: LXC > Options > Features > enable nesting (and keyctl for unprivileged), then restart the LXC."
  exit 1
fi
docker --version'

# --- copy files and start ---------------------------------------------------
echo "Copying files to $DIR ..."
COPYFILE_DISABLE=1 tar -cf - --exclude .env --exclude '.env.*' --exclude deploy.sh \
  docker-compose.yml Caddyfile setup.sh .env.example mosquitto ntfy README.md |
  rin "mkdir -p $DIR && tar -xf - -C $DIR && chmod +x $DIR/setup.sh $DIR/mosquitto/entrypoint.sh $DIR/ntfy/entrypoint.sh"
if [ -n "$NEW_ENV" ]; then
  printf '%s\n' "$NEW_ENV" | rin "umask 077 && cat > $DIR/.env"
fi

echo "Starting Pilotflame server ..."
echo
r "cd $DIR && GH_HOST_IP=$IP ./setup.sh"
echo
echo "Done. Later updates: run ./server/deploy.sh again (settings and password are kept)."
