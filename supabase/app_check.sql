-- supabase_app_check: the database side.
--
-- Run this whole file in the SQL editor or as a migration. It is re-runnable:
-- running it again changes nothing that is already right.
--
-- Why a table of hashed tokens, and not a stateless HMAC token: revoking is a
-- delete, nothing needs pgcrypto or Vault, and a lookup by primary key is as
-- cheap as checking a signature once per query. The database keeps only the
-- sha256 of each token, so a leaked row cannot be replayed.
--
-- How to use:
--   - The app-check Edge Function (service_role) calls the public wrappers at
--     the end of this file through PostgREST rpc (POST /rest/v1/rpc/<name>),
--     so the app_check schema does not have to be exposed in the Data API:
--       rpc('app_check_count_request', { p_ip_hash }) first, on every request:
--         how many the client's address made this minute, for the rate limit;
--       rpc('app_check_issue_challenge') before the attestation: a challenge
--         the app embeds in it;
--       rpc('app_check_consume_challenge', { p_challenge }) with the
--         attestation: true once, false after that or once expired;
--       rpc('app_check_store_app_attest_key'), rpc('app_check_app_attest_key')
--         and rpc('app_check_update_app_attest_counter') for App Attest keys;
--       rpc('app_check_issue_token', { p_app_id: 'com.example.app',
--         p_platform: 'android' }) after verifying it: the token, once; the
--         app sends it in the x-app-check header; with p_limited_use: true,
--         a single-use token for app_check.consume(), which the app sends
--         in x-app-check-limited-use, next to its normal token;
--       rpc('app_check_count_exchange', { p_platform, p_app_version,
--         p_verdict }) after each exchange, for the metrics.
--   - Before enforcing: select * from app_check.exchange_metrics (Studio).
--   - RLS policies require it, wrapped in a select so Postgres runs it once
--     per query instead of once per row:
--       create policy ... using ((select app_check.verified()) and ...);
--   - Sensitive calls require a limited-use token, used up by the call:
--       if not app_check.consume() then raise ... end if;
--     in a function called with POST (rpc), never in a GET's RLS policy:
--     GET requests run read-only, and consume() deletes. After it returns
--     true, no error: report failure as one scalar value (see consume()).
--   - Revoke: delete from app_check.tokens where app_id = '...';
--     the debug provider's: delete from app_check.tokens where platform = 'debug';
--   - With pg_cron, expired tokens and challenges, past minutes' request
--     counts and exchange counts over 90 days old are deleted every hour.
--     Without it, verified() and consume_challenge() still refuse expired
--     rows and old request counts are never read again, but nothing deletes
--     them: run the deletes in the
--     'app-check-delete-expired' job below on your own schedule.

-- Re-running this on a live database: the alters and enables below take
-- locks every verified() query would queue behind. Fail instead of waiting.
set lock_timeout = '5s';

create schema if not exists app_check;
grant usage on schema app_check to anon, authenticated, service_role;

create table if not exists app_check.tokens (
  token_hash bytea primary key,
  app_id     text not null,
  platform   text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

-- Limited-use tokens: consume() accepts them, once; verified() never does.
-- An alter, so that running the file again adds it to an existing table.
alter table app_check.tokens add column if not exists limited_use boolean not null default false;

-- No policies: only the functions below, which run as the owner, touch it.
alter table app_check.tokens enable row level security;
revoke all on table app_check.tokens from public, anon, authenticated, service_role;

-- The three-argument version from before p_limited_use: left in place, it
-- would make every call without p_limited_use ambiguous.
drop function if exists app_check.issue_token(text, text, interval);

-- Returns a new token, 43 characters of base64url, valid for p_ttl. Only its
-- hash is stored: this is the only time anyone sees it.
create or replace function app_check.issue_token(
  p_app_id      text,
  p_platform    text,
  p_ttl         interval default interval '1 hour',
  p_limited_use boolean default false
)
returns text
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  -- Two v4 UUIDs: 244 bits from the server's strong random source, without pgcrypto.
  v_token text := translate(encode(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()), 'base64'),
                            '+/=', '-_');
begin
  if coalesce(p_app_id, '') = '' then
    raise exception 'app_check.issue_token: app_id is required' using errcode = '22023';
  end if;
  -- 'web': a Cloudflare Turnstile token, app_id the page's hostname.
  -- 'debug': exchanged for an APP_CHECK_DEBUG_TOKENS entry, app_id 'debug'.
  if p_platform is null or p_platform not in ('android', 'ios', 'web', 'debug') then
    raise exception 'app_check.issue_token: unsupported platform' using errcode = '22023';
  end if;
  if p_ttl is null or p_ttl <= interval '0' or p_ttl > interval '7 days' then
    raise exception 'app_check.issue_token: ttl must be positive and at most 7 days' using errcode = '22023';
  end if;

  insert into app_check.tokens (token_hash, app_id, platform, expires_at, limited_use)
  values (sha256(convert_to(v_token, 'UTF8')), p_app_id, p_platform, now() + p_ttl, p_limited_use);
  return v_token;
end;
$$;

-- True when the request's x-app-check header holds a token that was issued
-- and has not expired, and is not a limited-use one: that one would be
-- replayable here for as long as it lives. PostgREST puts the request
-- headers, names lowercased, in request.headers as JSON. Outside a request
-- (SQL editor, cron) it is false.
create or replace function app_check.verified()
returns boolean
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_token text;
begin
  begin
    v_token := current_setting('request.headers', true)::jsonb ->> 'x-app-check';
  exception when data_exception then
    -- Headers that are not JSON: refuse, rather than fail the whole query.
    return false;
  end;
  return v_token is not null and exists (
    select 1 from app_check.tokens
     where token_hash = sha256(convert_to(v_token, 'UTF8'))
       and not limited_use
       and expires_at > now());
end;
$$;

-- True once when the request's x-app-check-limited-use header holds an
-- unexpired limited-use token, which it deletes; false for anything else,
-- including every later call and a normal token (left as it is). Its own
-- header, so the normal token stays in x-app-check for verified() in the
-- same call. The check is the delete itself, one statement, as in
-- consume_challenge(). A delete needs a read-write transaction: in a GET
-- request, which PostgREST runs read-only, it fails with 25006 instead of
-- answering.
--
-- Once it returns true, the caller must finish without an error and report
-- failure as exactly one scalar value (boolean, text, json), never a setof
-- or table function, even one returning one row. PostgREST rolls back, this
-- delete with it, a call that fails, and also one that returned when the
-- client asked for a single object (Accept: application/vnd.pgrst.object+json)
-- and got another number of rows, or sent Prefer: handling=strict,
-- max-affected; the token could then be sent again, as many times as that
-- happens, until it expires. It also needs PostgREST's db-tx-end left at
-- commit, the default: with *-allow-override, Prefer: tx=rollback undoes any
-- call.
create or replace function app_check.consume()
returns boolean
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  v_token text;
begin
  begin
    v_token := current_setting('request.headers', true)::jsonb ->> 'x-app-check-limited-use';
  exception when data_exception then
    return false;
  end;
  delete from app_check.tokens
   where token_hash = sha256(convert_to(v_token, 'UTF8'))
     and limited_use
     and expires_at > now();
  return found;
end;
$$;

-- Single-use challenges, so a captured attestation cannot be replayed to get
-- new tokens. Hashed like tokens; no policies and no grants, as for tokens.
create table if not exists app_check.challenges (
  challenge_hash bytea primary key,
  expires_at     timestamptz not null
);

alter table app_check.challenges enable row level security;
revoke all on table app_check.challenges from public, anon, authenticated, service_role;

-- Returns a new challenge, 43 characters of base64url, valid for 5 minutes.
-- Both platforms bind its UTF-8 bytes, never base64-decoded: they are the App
-- Attest `challenge` (attestation) and `clientData` (assertion), and the Play
-- Integrity `requestHash` is their SHA-256 in lowercase hex.
create or replace function app_check.issue_challenge()
returns text
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare
  -- Same source as issue_token's tokens.
  v_challenge text := translate(encode(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()), 'base64'),
                                '+/=', '-_');
begin
  insert into app_check.challenges (challenge_hash, expires_at)
  values (sha256(convert_to(v_challenge, 'UTF8')), now() + interval '5 minutes');
  return v_challenge;
end;
$$;

-- True once for an issued, unexpired challenge; false for anything else,
-- including every later call. The check is the delete itself, one statement,
-- so of two concurrent calls only one deletes the row and gets true.
create or replace function app_check.consume_challenge(p_challenge text)
returns boolean
language plpgsql
volatile
security definer
set search_path = ''
as $$
begin
  delete from app_check.challenges
   where challenge_hash = sha256(convert_to(p_challenge, 'UTF8'))
     and expires_at > now();
  return found;
end;
$$;

-- App Attest keys, stored by the exchange after the key's attestation and
-- used for its later assertions. key_id is the raw 32-byte key id (SHA-256
-- of public_key), public_key the uncompressed P-256 point, counter the last
-- accepted assertion counter. No policies and no grants, as for tokens.
create table if not exists app_check.app_attest_keys (
  key_id     bytea primary key,
  app_id     text not null,
  public_key bytea not null,
  counter    bigint not null default 0,
  created_at timestamptz not null default now()
);

alter table app_check.app_attest_keys enable row level security;
revoke all on table app_check.app_attest_keys from public, anon, authenticated, service_role;

-- Stores a key after its attestation, counter 0. A key that is already stored
-- is left as it is (false), so its counter can never go back to 0.
create or replace function app_check.store_app_attest_key(
  p_key_id     bytea,
  p_app_id     text,
  p_public_key bytea
)
returns boolean
language plpgsql
volatile
security definer
set search_path = ''
as $$
begin
  insert into app_check.app_attest_keys (key_id, app_id, public_key)
  values (p_key_id, p_app_id, p_public_key)
  on conflict (key_id) do nothing;
  return found;
end;
$$;

-- The stored key and counter, or no row.
create or replace function app_check.app_attest_key(p_key_id bytea)
returns table (public_key bytea, counter bigint)
language sql
stable
security definer
set search_path = ''
as $$
  select k.public_key, k.counter from app_check.app_attest_keys k where k.key_id = p_key_id
$$;

-- Moves the counter forward after an assertion verified with the counter the
-- exchange read. True only if it was lower: of two concurrent assertions with
-- the same counter, the second waits for the first's row lock, then finds the
-- counter already there and gets false.
create or replace function app_check.update_app_attest_counter(p_key_id bytea, p_counter bigint)
returns boolean
language plpgsql
volatile
security definer
set search_path = ''
as $$
begin
  update app_check.app_attest_keys set counter = p_counter
   where key_id = p_key_id and counter < p_counter;
  return found;
end;
$$;

-- Requests per client address and minute, for the exchange's rate limit.
-- ip_hash is a keyed hash computed by the function: the address itself is
-- never stored. No policies and no grants, as for tokens.
create table if not exists app_check.request_counts (
  ip_hash  bytea not null,
  minute   timestamptz not null,
  requests integer not null default 1,
  primary key (ip_hash, minute)
);

alter table app_check.request_counts enable row level security;
revoke all on table app_check.request_counts from public, anon, authenticated, service_role;

-- Counts one request from p_ip_hash in the current minute and returns how many
-- it made in that minute, this one included. Counting and reading is one
-- statement: concurrent requests from one address each get their own number.
create or replace function app_check.count_request(p_ip_hash bytea)
returns integer
language sql
volatile
security definer
set search_path = ''
as $$
  insert into app_check.request_counts as c (ip_hash, minute)
  values (p_ip_hash, date_trunc('minute', now()))
  on conflict (ip_hash, minute) do update set requests = c.requests + 1
  returning c.requests
$$;

-- Exchanges per hour, platform, app version and verdict ('verified', 'debug',
-- 'rejected:<reason>' or 'unavailable'), to see who would be locked out
-- before enforcing. Read it through app_check.exchange_metrics. No policies
-- and no grants, as for tokens.
create table if not exists app_check.exchange_counts (
  hour        timestamptz not null,
  platform    text not null,
  app_version text not null,
  verdict     text not null,
  exchanges   integer not null default 1,
  primary key (hour, platform, app_version, verdict)
);

alter table app_check.exchange_counts enable row level security;
revoke all on table app_check.exchange_counts from public, anon, authenticated, service_role;

-- Counts one exchange in the current hour and returns that hour's count for
-- its labels. One statement, as for count_request: no count is lost.
create or replace function app_check.count_exchange(p_platform text, p_app_version text, p_verdict text)
returns integer
language sql
volatile
security definer
set search_path = ''
as $$
  insert into app_check.exchange_counts as c (hour, platform, app_version, verdict)
  values (date_trunc('hour', now()), p_platform, p_app_version, p_verdict)
  on conflict (hour, platform, app_version, verdict) do update set exchanges = c.exchanges + 1
  returning c.exchanges
$$;

-- What to read in Studio: each count, with its share of that hour's exchanges
-- on its platform. security_invoker: a reader needs the table's privileges
-- too, which no API role has, even if the view is granted to one by mistake.
create or replace view app_check.exchange_metrics with (security_invoker = true) as
select hour, platform, app_version, verdict, exchanges,
       round(100.0 * exchanges / sum(exchanges) over (partition by hour, platform), 1) as percent
  from app_check.exchange_counts;

revoke all on table app_check.exchange_metrics from public, anon, authenticated, service_role;

revoke all on function app_check.issue_token(text, text, interval, boolean) from public, anon, authenticated;
revoke all on function app_check.verified() from public, anon, authenticated;
revoke all on function app_check.consume() from public, anon, authenticated;
revoke all on function app_check.issue_challenge() from public, anon, authenticated;
revoke all on function app_check.consume_challenge(text) from public, anon, authenticated;
revoke all on function app_check.store_app_attest_key(bytea, text, bytea) from public, anon, authenticated;
revoke all on function app_check.app_attest_key(bytea) from public, anon, authenticated;
revoke all on function app_check.update_app_attest_counter(bytea, bigint) from public, anon, authenticated;
revoke all on function app_check.count_request(bytea) from public, anon, authenticated;
revoke all on function app_check.count_exchange(text, text, text) from public, anon, authenticated;
grant execute on function app_check.issue_token(text, text, interval, boolean) to service_role;
grant execute on function app_check.verified() to anon, authenticated, service_role;
-- Like verified(): it can only use up the token the caller sent.
grant execute on function app_check.consume() to anon, authenticated, service_role;
grant execute on function app_check.issue_challenge() to service_role;
grant execute on function app_check.consume_challenge(text) to service_role;
grant execute on function app_check.store_app_attest_key(bytea, text, bytea) to service_role;
grant execute on function app_check.app_attest_key(bytea) to service_role;
grant execute on function app_check.update_app_attest_counter(bytea, bigint) to service_role;
grant execute on function app_check.count_request(bytea) to service_role;
grant execute on function app_check.count_exchange(text, text, text) to service_role;

-- What the Edge Function calls with supabase-js rpc(). The Data API exposes
-- public, not app_check, so these thin wrappers save a setup step. They run
-- as the caller (not security definer): even if granted to anon by mistake,
-- the app_check functions above still refuse anon. The three-argument
-- app_check_issue_token is dropped as app_check.issue_token's is.
drop function if exists public.app_check_issue_token(text, text, interval);

create or replace function public.app_check_issue_token(
  p_app_id      text,
  p_platform    text,
  p_ttl         interval default interval '1 hour',
  p_limited_use boolean default false
)
returns text
language sql
volatile
set search_path = ''
as $$
  select app_check.issue_token(p_app_id, p_platform, p_ttl, p_limited_use)
$$;

create or replace function public.app_check_issue_challenge()
returns text
language sql
volatile
set search_path = ''
as $$
  select app_check.issue_challenge()
$$;

create or replace function public.app_check_consume_challenge(p_challenge text)
returns boolean
language sql
volatile
set search_path = ''
as $$
  select app_check.consume_challenge(p_challenge)
$$;

create or replace function public.app_check_store_app_attest_key(
  p_key_id     bytea,
  p_app_id     text,
  p_public_key bytea
)
returns boolean
language sql
volatile
set search_path = ''
as $$
  select app_check.store_app_attest_key(p_key_id, p_app_id, p_public_key)
$$;

create or replace function public.app_check_app_attest_key(p_key_id bytea)
returns table (public_key bytea, counter bigint)
language sql
stable
set search_path = ''
as $$
  select * from app_check.app_attest_key(p_key_id)
$$;

create or replace function public.app_check_update_app_attest_counter(p_key_id bytea, p_counter bigint)
returns boolean
language sql
volatile
set search_path = ''
as $$
  select app_check.update_app_attest_counter(p_key_id, p_counter)
$$;

create or replace function public.app_check_count_request(p_ip_hash bytea)
returns integer
language sql
volatile
set search_path = ''
as $$
  select app_check.count_request(p_ip_hash)
$$;

create or replace function public.app_check_count_exchange(p_platform text, p_app_version text, p_verdict text)
returns integer
language sql
volatile
set search_path = ''
as $$
  select app_check.count_exchange(p_platform, p_app_version, p_verdict)
$$;

-- service_role only. Supabase's default privileges grant execute on every new
-- public function to anon and authenticated; these revokes take that back.
revoke all on function public.app_check_issue_token(text, text, interval, boolean) from public, anon, authenticated;
revoke all on function public.app_check_issue_challenge() from public, anon, authenticated;
revoke all on function public.app_check_consume_challenge(text) from public, anon, authenticated;
revoke all on function public.app_check_store_app_attest_key(bytea, text, bytea) from public, anon, authenticated;
revoke all on function public.app_check_app_attest_key(bytea) from public, anon, authenticated;
revoke all on function public.app_check_update_app_attest_counter(bytea, bigint) from public, anon, authenticated;
revoke all on function public.app_check_count_request(bytea) from public, anon, authenticated;
revoke all on function public.app_check_count_exchange(text, text, text) from public, anon, authenticated;
grant execute on function public.app_check_issue_token(text, text, interval, boolean) to service_role;
grant execute on function public.app_check_issue_challenge() to service_role;
grant execute on function public.app_check_consume_challenge(text) to service_role;
grant execute on function public.app_check_store_app_attest_key(bytea, text, bytea) to service_role;
grant execute on function public.app_check_app_attest_key(bytea) to service_role;
grant execute on function public.app_check_update_app_attest_counter(bytea, bigint) to service_role;
grant execute on function public.app_check_count_request(bytea) to service_role;
grant execute on function public.app_check_count_exchange(text, text, text) to service_role;

-- Scheduled only where pg_cron is installed, so the file loads without it.
-- Same name, same job: running the file again updates it. Exchange counts are
-- kept 90 days: a few releases' adoption, to compare before and after each.
do $$
begin
  if to_regprocedure('cron.schedule(text, text, text)') is not null then
    perform cron.schedule('app-check-delete-expired', '0 * * * *',
                          'delete from app_check.tokens where expires_at < now(); '
                          'delete from app_check.challenges where expires_at < now(); '
                          'delete from app_check.request_counts where minute < date_trunc(''minute'', now()); '
                          'delete from app_check.exchange_counts where hour < now() - interval ''90 days''');
  end if;
end
$$;

-- What requireAppCheck() calls from your own Edge Functions
-- (supabase/functions/_shared/require_app_check.ts): verified() itself, over
-- the Data API, with the x-app-check header the function forwards. Same grants
-- as verified(): it only says whether the token the caller sent is valid,
-- which tells nothing to a caller without one. Runs as the caller, like the
-- wrappers above.
create or replace function public.app_check_verified()
returns boolean
language sql
stable
set search_path = ''
as $$
  select app_check.verified()
$$;

revoke all on function public.app_check_verified() from public;
grant execute on function public.app_check_verified() to anon, authenticated, service_role;

-- What requireAppCheck(req, { consume: true }) calls: consume() over the Data
-- API, with POST, so in a read-write transaction, with the
-- x-app-check-limited-use header the function forwards. Same grants as
-- consume().
create or replace function public.app_check_consume()
returns boolean
language sql
volatile
set search_path = ''
as $$
  select app_check.consume()
$$;

revoke all on function public.app_check_consume() from public;
grant execute on function public.app_check_consume() to anon, authenticated, service_role;

-- Set at the top for this file only: a later migration on the same
-- connection keeps its own.
reset lock_timeout;
