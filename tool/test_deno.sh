#!/usr/bin/env bash
# Runs the Deno tests under supabase/functions in Docker, on the Deno version
# the Supabase Edge Runtime is based on. The container is always removed, pass
# or fail. Needs network access to fetch the pinned npm:/jsr: dependencies.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
name="app-check-deno-test-$$"

trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

# Env access for the test of requireAppCheck() reading its own key and URL.
docker create --name "$name" --memory 1g denoland/deno:2.1.4 \
  test --allow-env=SUPABASE_URL,SUPABASE_PUBLISHABLE_KEYS,SUPABASE_ANON_KEY \
  /work/functions "$@" >/dev/null
# docker cp, not a bind mount: no SELinux relabelling of the checkout.
docker cp "$root/supabase" "$name:/work"
docker start -a "$name"
