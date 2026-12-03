#!/bin/sh
# Anonymous clients may only use unguessable "gh-..." topics; everything else is closed,
# so the server is not an open push relay for others.
set -eu
mkdir -p /var/lib/ntfy
cat > /tmp/server.yml <<YML
base-url: "$NTFY_BASE_URL"
listen-http: ":80"
behind-proxy: true
auth-file: "/var/lib/ntfy/user.db"
auth-default-access: "deny-all"
cache-duration: "12h"
log-level: "error"
YML
# iPhone: Apple only delivers pushes through ntfy.sh. With an upstream, ntfy.sh gets a
# "poll" with a hash of the topic URL (no text); the ntfy app then fetches the message
# from this server. GH_NTFY_UPSTREAM= (empty) turns this off: iPhones then only see
# pushes when the ntfy app is open or refreshes.
if [ -n "${NTFY_UPSTREAM:-}" ]; then
  echo "upstream-base-url: \"$NTFY_UPSTREAM\"" >> /tmp/server.yml
fi
ntfy serve --config /tmp/server.yml &
pid=$!
until [ -s /var/lib/ntfy/user.db ]; do sleep 1; done
ntfy access --auth-file /var/lib/ntfy/user.db everyone 'gh-*' read-write >/dev/null
wait "$pid"
