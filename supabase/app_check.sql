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
--   - The Edge Function (service_role), after verifying the attestation:
--       select app_check.issue_token('com.example.app', 'android');
--     returns the token once; the app sends it in the x-app-check header.
--   - RLS policies require it, wrapped in a select so Postgres runs it once
--     per query instead of once per row:
--       create policy ... using ((select app_check.verified()) and ...);
--   - Revoke: delete from app_check.tokens where app_id = '...';
--   - With pg_cron, expired tokens are deleted every hour. Without it,
--     verified() still refuses them; run the delete in the
--     'app-check-delete-expired' job below on your own schedule.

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

revoke all on function app_check.issue_token(text, text, interval) from public, anon, authenticated;
revoke all on function app_check.verified() from public, anon, authenticated;
grant execute on function app_check.issue_token(text, text, interval) to service_role;
grant execute on function app_check.verified() to anon, authenticated, service_role;

-- Scheduled only where pg_cron is installed, so the file loads without it.
-- Same name, same job: running the file again updates it.
do $$
begin
  if to_regprocedure('cron.schedule(text, text, text)') is not null then
    perform cron.schedule('app-check-delete-expired', '0 * * * *',
                          'delete from app_check.tokens where expires_at < now()');
  end if;
end
$$;
