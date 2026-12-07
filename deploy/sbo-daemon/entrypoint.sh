#!/bin/sh
set -e

mkdir -p /data/repos
# Remove a stale unix socket left by a non-graceful container exit, else the
# daemon refuses to start ("Socket already exists").
rm -f /data/daemon.sock

# Key files come from the app's settings and nowhere else: a file left on the
# mount by an earlier deploy is removed, so a key that was unset (or a
# protocol v1 key from before the 2026-12 regenesis) is never loaded. Set with
# `dokku config:set sbo-daemon <VAR>=<hex seed>`; `mingo genesis` writes the
# values (checkpoint-key.json, node-key.json).
#   SBO_CHECKPOINT_KEY  [checkpoint] key_file  name sys-checkpointer
#   SBO_NODE_KEY        [node] key_file        name sys-node (signs the DNSSEC
#                                              evidence refreshes)
write_key() { # <value> <file>
  if [ -n "$1" ]; then
    printf '{"secret_key":"%s"}' "$1" > "$2"
    chmod 600 "$2"
  else
    rm -f "$2"
  fi
}
write_key "${SBO_CHECKPOINT_KEY:-}" /data/checkpoint-key.json
write_key "${SBO_NODE_KEY:-}" /data/node-key.json
# [attest] is off (config.toml); its v1 key file goes.
rm -f /data/attest-key.json

# Which genesis this node follows is a setting, not part of the image:
#   SBO_GENESIS_BLOCK  the Avail block the genesis landed in (B)
#   SBO_GENESIS_HASH   sha256:<hex> of the genesis (optional; the daemon logs
#                      "Genesis verified" or "GENESIS VERIFICATION FAILED")
# Unset, the node follows nothing and serves nothing: that is the state
# between a deploy and the genesis being submitted. Changing the block wipes
# /data state once (the marker below) and rebuilds from the new genesis; a
# regenesis is `dokku config:set sbo-daemon SBO_GENESIS_BLOCK=… SBO_GENESIS_HASH=…`.
#
# History: the anchor was written into this file until the 2026-12 protocol v2
# regenesis (last v1 anchor B=3899192). A reset can lose a race with a retiring
# old container that re-seeds /data/repos.json (2026-09-18); check
# `cat /data/repos.json` after any change of anchor, and to force another
# reset remove the marker file.
B="${SBO_GENESIS_BLOCK:-}"
RESET_MARKER="/data/.reset-v2-genesis-${B:-none}"
if [ ! -f "$RESET_MARKER" ]; then
  echo "genesis reset: wiping /data state (anchor: ${B:-none})"
  rm -rf /data/.sbo /data/repos /data/repos.json /data/snapshots
  mkdir -p /data/repos
  touch "$RESET_MARKER"
fi

if [ -z "$B" ]; then
  [ -f /data/repos.json ] || echo '[]' > /data/repos.json
  echo "no SBO_GENESIS_BLOCK: following nothing"
else
  # Self-heal a head/state mismatch: if the state index is gone but a head was
  # carried over in repos.json, reads return nothing forever. Drop repos.json
  # so the seed below starts again from the genesis.
  STATE_DIR=/data/.sbo/repos/avail_turing_506/state
  if [ -f /data/repos.json ] && [ ! -d "$STATE_DIR" ]; then
    echo "state index missing at $STATE_DIR: starting again from the genesis"
    rm -f /data/repos.json
  fi
  # Register the repository with head one below the genesis block, so sync
  # replays the genesis and everything after it on app 506. Anything older on
  # the app is below the head and invisible. The id is derived from the bare
  # repo URI, so it is the same across regenesis.
  if [ ! -f /data/repos.json ]; then
    if [ -n "${SBO_GENESIS_HASH:-}" ]; then EXPECT="\"$SBO_GENESIS_HASH\""; else EXPECT=null; fi
    cat > /data/repos.json <<JSON
[{"id":"f86a7b415defc6cf","uri":{"chain":{"namespace":"avail","reference":"turing"},"app_id":506,"first_block":$B,"path":null,"query":{"genesis":null,"as_of":null,"content_hash":null,"content_type":null,"content_schema":null,"encoding":null,"size":null,"extra":{}}},"display_uri":"sbo+raw://avail:turing:506/","path":"/data/repos/mingo","head":$((B - 1)),"created_at":$(date +%s),"expected_genesis":$EXPECT}]
JSON
    echo "seeded /data/repos.json (genesis block $B)"
  fi
fi

# This node follows one database. If another is added later, the repository
# that owns it keeps its own runbook; note that any change in this directory
# redeploys and restarts the daemon, which re-processes from the lowest head
# across every repo it follows.

exec sbo-daemon --config /app/config.toml start --foreground
