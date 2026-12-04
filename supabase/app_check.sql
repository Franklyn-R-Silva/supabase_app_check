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
--   - The Edge Function (service_role) calls the public wrappers at the end of
--     this file through supabase-js rpc(), so the app_check schema does not
--     have to be exposed in the Data API:
--       rpc('app_check_issue_challenge') before the attestation: a challenge
--         the app embeds in it;
--       rpc('app_check_consume_challenge', { p_challenge }) with the
--         attestation: true once, false after that or once expired;
--       rpc('app_check_issue_token', { p_app_id: 'com.example.app',
--         p_platform: 'android' }) after verifying it: the token, once; the
--         app sends it in the x-app-check header.
--   - RLS policies require it, wrapped in a select so Postgres runs it once
--     per query instead of once per row:
--       create policy ... using ((select app_check.verified()) and ...);
--   - Revoke: delete from app_check.tokens where app_id = '...';
--   - With pg_cron, expired tokens and challenges are deleted every hour.
--     Without it, verified() and consume_challenge() still refuse them; run
--     the deletes in the 'app-check-delete-expired' job below on your own
--     schedule.

create schema if not exists app_check;
grant usage on schema app_check to anon, authenticated, service_role;

create table if not exists app_check.tokens (
  token_hash bytea primary key,
  app_id     text not null,
  platform   text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

-- No policies: only the functions below, which run as the owner, touch it.
alter table app_check.tokens enable row level security;
revoke all on table app_check.tokens from public, anon, authenticated, service_role;

-- Returns a new token, 43 characters of base64url, valid for p_ttl. Only its
-- hash is stored: this is the only time anyone sees it.
create or replace function app_check.issue_token(
  p_app_id   text,
  p_platform text,
  p_ttl      interval default interval '1 hour'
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
  if p_platform is null or p_platform not in ('android', 'ios') then
    raise exception 'app_check.issue_token: unsupported platform' using errcode = '22023';
  end if;
  if p_ttl is null or p_ttl <= interval '0' or p_ttl > interval '7 days' then
    raise exception 'app_check.issue_token: ttl must be positive and at most 7 days' using errcode = '22023';
  end if;

  insert into app_check.tokens (token_hash, app_id, platform, expires_at)
  values (sha256(convert_to(v_token, 'UTF8')), p_app_id, p_platform, now() + p_ttl);
  return v_token;
end;
$$;

-- True when the request's x-app-check header holds a token that was issued
-- and has not expired. PostgREST puts the request headers, names lowercased,
-- in request.headers as JSON. Outside a request (SQL editor, cron) it is false.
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
       and expires_at > now());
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

revoke all on function app_check.issue_token(text, text, interval) from public, anon, authenticated;
revoke all on function app_check.verified() from public, anon, authenticated;
revoke all on function app_check.issue_challenge() from public, anon, authenticated;
revoke all on function app_check.consume_challenge(text) from public, anon, authenticated;
grant execute on function app_check.issue_token(text, text, interval) to service_role;
grant execute on function app_check.verified() to anon, authenticated, service_role;
grant execute on function app_check.issue_challenge() to service_role;
grant execute on function app_check.consume_challenge(text) to service_role;

-- What the Edge Function calls with supabase-js rpc(). The Data API exposes
-- public, not app_check, so these thin wrappers save a setup step. They run
-- as the caller (not security definer): even if granted to anon by mistake,
-- the app_check functions above still refuse anon.
create or replace function public.app_check_issue_token(
  p_app_id   text,
  p_platform text,
  p_ttl      interval default interval '1 hour'
)
returns text
language sql
volatile
set search_path = ''
as $$
  select app_check.issue_token(p_app_id, p_platform, p_ttl)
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

-- service_role only. Supabase's default privileges grant execute on every new
-- public function to anon and authenticated; these revokes take that back.
revoke all on function public.app_check_issue_token(text, text, interval) from public, anon, authenticated;
revoke all on function public.app_check_issue_challenge() from public, anon, authenticated;
revoke all on function public.app_check_consume_challenge(text) from public, anon, authenticated;
grant execute on function public.app_check_issue_token(text, text, interval) to service_role;
grant execute on function public.app_check_issue_challenge() to service_role;
grant execute on function public.app_check_consume_challenge(text) to service_role;

-- Scheduled only where pg_cron is installed, so the file loads without it.
-- Same name, same job: running the file again updates it.
do $$
begin
  if to_regprocedure('cron.schedule(text, text, text)') is not null then
    perform cron.schedule('app-check-delete-expired', '0 * * * *',
                          'delete from app_check.tokens where expires_at < now(); '
                          'delete from app_check.challenges where expires_at < now()');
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
