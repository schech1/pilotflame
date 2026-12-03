#!/bin/sh
# GH_MODE=tls:       waits for Caddy's certificate, MQTT over TLS on 8883, reloads it twice a day
# GH_MODE=websocket: plain WebSocket on 9001 inside Docker; Cloudflare adds TLS in front
set -eu
conf=/mosquitto/gh.conf
cat /gh/mosquitto.conf > "$conf"

rm -f /mosquitto/passwd
touch /mosquitto/passwd && chmod 600 /mosquitto/passwd
mosquitto_passwd -b /mosquitto/passwd "$GH_MQTT_USER" "$GH_MQTT_PASSWORD"
chown mosquitto:mosquitto /mosquitto/passwd

if [ "${GH_MODE:-tls}" = websocket ]; then
  printf 'listener 9001\nprotocol websockets\n' >> "$conf"
  exec mosquitto -c "$conf"
fi

src=/caddy/caddy/certificates/acme-v02.api.letsencrypt.org-directory/$GH_DOMAIN
mkdir -p /mosquitto/certs
until [ -s "$src/$GH_DOMAIN.crt" ] && [ -s "$src/$GH_DOMAIN.key" ]; do
  echo "waiting for TLS certificate of $GH_DOMAIN ..."; sleep 5
done
copy() {
  cp "$src/$GH_DOMAIN.crt" /mosquitto/certs/cert.pem
  cp "$src/$GH_DOMAIN.key" /mosquitto/certs/key.pem
  chown mosquitto:mosquitto /mosquitto/certs/*.pem
  chmod 600 /mosquitto/certs/key.pem
}
copy
printf 'listener 8883\ncertfile /mosquitto/certs/cert.pem\nkeyfile /mosquitto/certs/key.pem\ntls_version tlsv1.2\n' >> "$conf"
mosquitto -c "$conf" &
pid=$!
while sleep 43200; do copy; kill -HUP "$pid"; done &
wait "$pid"
