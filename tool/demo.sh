#!/usr/bin/env bash
# The example app on http://localhost:8000, against this repository's own SQL
# file and Edge Function: Postgres, PostgREST and Deno in Docker, no Supabase
# project. A browser cannot attest here, so the app uses the debug provider.
# Ctrl+C removes everything. Needs Docker, Flutter and openssl.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
name="app-check-demo"
secret="$(openssl rand -hex 32)"
debug_token="$(openssl rand -hex 16)"

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# A key as Supabase's legacy ones: a JWT that names the role.
key() {
  local body
  body="$(printf '{"alg":"HS256","typ":"JWT"}' | b64url).$(printf '{"role":"%s"}' "$1" | b64url)"
  echo "$body.$(printf %s "$body" | openssl dgst -sha256 -hmac "$secret" -binary | b64url)"
}

cleanup() {
  docker rm -f "$name" "$name-db" "$name-rest" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

# Profile, not release: DebugProvider throws in release builds.
(cd "$root/example" && flutter build web --profile --no-web-resources-cdn \
  --dart-define=SUPABASE_URL=http://localhost:8000 \
  --dart-define=SUPABASE_ANON_KEY="$(key anon)" \
  --dart-define=APP_CHECK_DEBUG_TOKEN="$debug_token")

docker network create "$name" >/dev/null
docker run -d --name "$name-db" --network "$name" \
  -e POSTGRES_PASSWORD=postgres postgres:17-alpine >/dev/null
docker cp "$root/supabase" "$name-db:/supabase"
docker cp "$root/tool/demo" "$name-db:/demo"
# TCP answers only once the image's init is over.
until docker exec "$name-db" pg_isready -q -h 127.0.0.1 -U postgres; do sleep 1; done
docker exec "$name-db" psql -X -q -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 \
  -f /demo/roles.sql -f /supabase/app_check.sql -f /demo/notes.sql

docker run -d --name "$name-rest" --network "$name" \
  -e PGRST_DB_URI="postgres://authenticator:postgres@$name-db/postgres" \
  -e PGRST_DB_ANON_ROLE=anon -e PGRST_JWT_SECRET="$secret" \
  postgrest/postgrest:v14.1 >/dev/null

docker create --name "$name" --network "$name" -p 127.0.0.1:8000:8000 \
  -e SUPABASE_URL=http://localhost:8000 -e REST_URL="http://$name-rest:3000" \
  -e SUPABASE_SERVICE_ROLE_KEY="$(key service_role)" \
  -e APP_CHECK_DEBUG_TOKENS="$debug_token" \
  denoland/deno:2.1.4 run --allow-env --allow-net --allow-read=/tmp \
  /tmp/tool/demo/server.ts >/dev/null
docker cp "$root/supabase" "$name:/tmp/supabase"
docker cp "$root/tool" "$name:/tmp/tool"
docker cp "$root/example/build/web" "$name:/tmp/web"
docker start -a "$name"
