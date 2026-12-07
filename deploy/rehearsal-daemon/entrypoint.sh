#!/bin/sh
# REHEARSAL ONLY. Keys come from the app's config, as in deploy/sbo-daemon.
# The genesis is put on the local chain and registered in /data/repos.json by
# hand (browserid-ng docs/plans/2026-12-06-cutover-operator-instructions.md);
# until then the daemon follows nothing.
set -eu
if [ -n "${SBO_CHECKPOINT_KEY:-}" ]; then
  printf '{"secret_key":"%s"}' "$SBO_CHECKPOINT_KEY" > /data/checkpoint-key.json
  chmod 600 /data/checkpoint-key.json
fi
if [ -n "${SBO_NODE_KEY:-}" ]; then
  printf '{"secret_key":"%s"}' "$SBO_NODE_KEY" > /data/node-key.json
  chmod 600 /data/node-key.json
fi
mkdir -p /data/chain /data/repos /data/snapshots
[ -f /data/repos.json ] || echo '[]' > /data/repos.json
rm -f /data/daemon.sock /data/daemon.pid
exec sbo-daemon --config /app/config.toml start --foreground
