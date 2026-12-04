-- Tests for supabase/app_check.sql on a plain Postgres. Run it with
-- tool/test_sql.sh. The first part stands in for what a Supabase project
-- already has; it is not part of what users install.

set client_min_messages = warning;

-- =============================================================================
-- Supabase stand-ins
-- =============================================================================

create role anon nologin;
create role authenticated nologin;
create role service_role nologin bypassrls;

-- Grants on everything new to the API roles, worse than any project's
-- defaults, so the script's revokes are really exercised.
alter default privileges grant all on tables to anon, authenticated, service_role;
alter default privileges grant all on functions to anon, authenticated, service_role;

-- =============================================================================
-- Helpers
-- =============================================================================

create schema test;
grant usage on schema test to public;

-- Acts as p_role, with p_headers as PostgREST's request.headers, until the
-- transaction ends.
create function test.act_as(p_role text, p_headers text default null)
returns void language plpgsql as $$
begin
  perform set_config('role', p_role, true);
  perform set_config('request.headers', coalesce(p_headers, ''), true);
end
$$;

-- The request.headers PostgREST sets for a request carrying p_token.
create function test.headers(p_token text) returns text language sql immutable as $$
  select jsonb_build_object('accept', '*/*', 'x-app-check', p_token)::text
$$;

create function test.expect_error(p_sql text, p_state text) returns void language plpgsql as $$
declare
  v_state text;
begin
  begin
    execute p_sql;
  exception when others then
    v_state := sqlstate;
  end;
  if v_state is distinct from p_state then
    raise exception 'expected % but got % from: %', p_state, coalesce(v_state, 'no error'), p_sql;
  end if;
end
$$;

-- =============================================================================
-- The script
-- =============================================================================

\echo '== install the script twice without pg_cron'
\ir ../app_check.sql
\ir ../app_check.sql

do $$
begin
  assert current_setting('request.headers', true) is null, 'no request yet';
  assert not app_check.verified(), 'outside a request (SQL editor, cron) it is false';
end
$$;

-- pg_cron: records every schedule, replacing a job of the same name as the
-- real one does.
create schema cron;
create table cron.job (jobname text primary key, schedule text, command text);
create function cron.schedule(job_name text, schedule text, command text)
returns bigint language sql as $$
  insert into cron.job values (job_name, schedule, command)
  on conflict (jobname) do update set schedule = excluded.schedule, command = excluded.command;
  select 1::bigint
$$;

\echo '== install it twice with pg_cron: one hourly cleanup job'
\ir ../app_check.sql
\ir ../app_check.sql

do $$
begin
  assert (select count(*) from cron.job) = 1, 'one job';
  assert (select schedule from cron.job where jobname = 'app-check-delete-expired') = '0 * * * *',
         'the cleanup job, hourly';
  assert (select relrowsecurity from pg_class where oid = 'app_check.tokens'::regclass),
         'rls on the tokens table';
  assert (select provolatile from pg_proc where oid = 'app_check.verified()'::regprocedure) = 's',
         'verified() is stable';
end
$$;

\echo '== permissions'
do $$
declare
  who  text;
  priv text;
begin
  foreach who in array array['anon', 'authenticated'] loop
    assert has_function_privilege(who, 'app_check.verified()', 'execute'), who || ' runs verified()';
    assert not has_function_privilege(who, 'app_check.issue_token(text, text, interval)', 'execute'),
           who || ' cannot issue tokens';
    foreach priv in array array['select', 'insert', 'update', 'delete', 'truncate'] loop
      assert not has_table_privilege(who, 'app_check.tokens', priv), who || ' ' || priv || ' on tokens';
    end loop;
  end loop;
  assert not has_function_privilege('public', 'app_check.issue_token(text, text, interval)', 'execute'),
         'public cannot issue tokens';
  assert has_function_privilege('service_role', 'app_check.issue_token(text, text, interval)', 'execute'),
         'service_role issues tokens';
  assert has_function_privilege('service_role', 'app_check.verified()', 'execute'),
         'service_role runs verified()';
  assert not has_table_privilege('service_role', 'app_check.tokens', 'select'),
         'service_role goes through issue_token, not the table';
end
$$;

do $$
begin
  perform test.act_as('anon');
  perform test.expect_error('select * from app_check.tokens', '42501');
  perform test.expect_error($q$select app_check.issue_token('com.example.app', 'android')$q$, '42501');
  perform test.act_as('authenticated');
  perform test.expect_error('select * from app_check.tokens', '42501');
  perform test.expect_error($q$select app_check.issue_token('com.example.app', 'android')$q$, '42501');
  perform test.act_as('postgres');
end
$$;

\echo '== issue_token stores only the hash and refuses bad input'
do $$
declare
  v_token text;
begin
  perform test.act_as('service_role');
  v_token := app_check.issue_token('com.example.app', 'android');
  perform test.act_as('postgres');

  assert v_token ~ '^[A-Za-z0-9_-]{43}$', format('a 43-character base64url token, got %s', v_token);
  assert (select count(*) from app_check.tokens
           where token_hash = sha256(convert_to(v_token, 'UTF8'))
             and app_id = 'com.example.app' and platform = 'android'
             and expires_at = now() + interval '1 hour') = 1,
         'one row, its hash, valid for an hour';
  assert app_check.issue_token('com.example.app', 'ios', interval '5 minutes') <> v_token, 'tokens differ';

  perform test.expect_error($q$select app_check.issue_token(null, 'android')$q$, '22023');
  perform test.expect_error($q$select app_check.issue_token('', 'android')$q$, '22023');
  perform test.expect_error($q$select app_check.issue_token('com.example.app', 'web')$q$, '22023');
  perform test.expect_error($q$select app_check.issue_token('com.example.app', null)$q$, '22023');
  perform test.expect_error($q$select app_check.issue_token('com.example.app', 'ios', null)$q$, '22023');
  perform test.expect_error($q$select app_check.issue_token('com.example.app', 'ios', interval '0')$q$, '22023');
  perform test.expect_error($q$select app_check.issue_token('com.example.app', 'ios', interval '8 days')$q$, '22023');
end
$$;

\echo '== verified(): valid, expired, forged, missing and malformed'
do $$
declare
  v_valid   text := app_check.issue_token('com.example.app', 'android');
  v_expired text := app_check.issue_token('com.example.app', 'ios');
begin
  update app_check.tokens set expires_at = now() - interval '1 second'
   where token_hash = sha256(convert_to(v_expired, 'UTF8'));

  perform test.act_as('anon', test.headers(v_valid));
  assert app_check.verified(), 'valid token';
  perform test.act_as('authenticated', test.headers(v_valid));
  assert app_check.verified(), 'valid token, signed in';

  perform test.act_as('anon', test.headers(v_expired));
  assert not app_check.verified(), 'expired token';
  perform test.act_as('anon', test.headers(rpad('forged', 43, '_')));
  assert not app_check.verified(), 'forged token';
  perform test.act_as('anon', test.headers(encode(sha256(convert_to(v_valid, 'UTF8')), 'hex')));
  assert not app_check.verified(), 'the stored hash is not a token';
  perform test.act_as('anon', test.headers(''));
  assert not app_check.verified(), 'empty header';

  perform test.act_as('anon', '{"accept": "*/*"}');
  assert not app_check.verified(), 'no x-app-check header';
  perform test.act_as('anon');
  assert not app_check.verified(), 'request.headers empty';
  perform test.act_as('anon', '{"x-app-check": ');
  assert not app_check.verified(), 'request.headers not JSON';
  perform test.act_as('anon', '["x-app-check"]');
  assert not app_check.verified(), 'request.headers not an object';

  perform test.act_as('postgres');
end
$$;

\echo '== the cleanup job deletes expired tokens only'
do $$
declare
  v_valid text := app_check.issue_token('com.example.app', 'android');
begin
  update app_check.tokens set expires_at = now() - interval '1 second'
   where token_hash <> sha256(convert_to(v_valid, 'UTF8'));
  execute (select command from cron.job where jobname = 'app-check-delete-expired');
  assert (select array_agg(token_hash) from app_check.tokens) = array[sha256(convert_to(v_valid, 'UTF8'))],
         'only the valid token is left';
end
$$;

\echo '== a policy with (select app_check.verified()) gates a table, evaluated once per query'
create table public.notes (id int primary key, body text);
alter table public.notes enable row level security;
create policy notes_app_check on public.notes for select to anon, authenticated
  using ((select app_check.verified()));
insert into public.notes values (1, 'one'), (2, 'two');

do $$
declare
  v_token text := app_check.issue_token('com.example.app', 'android');
  v_plan  text;
begin
  perform test.act_as('anon', test.headers(v_token));
  assert (select count(*) from public.notes) = 2, 'a valid token sees the rows';
  perform test.act_as('anon', test.headers(rpad('forged', 43, '_')));
  assert (select count(*) from public.notes) = 0, 'a forged token sees none';
  perform test.act_as('anon');
  assert (select count(*) from public.notes) = 0, 'no token sees none';

  -- An InitPlan runs once and its result is reused for every row.
  for v_plan in execute 'explain (costs off) select * from public.notes' loop
    exit when v_plan like '%InitPlan%';
  end loop;
  assert v_plan like '%InitPlan%', 'verified() is an InitPlan, not a per-row filter';
  perform test.act_as('postgres');
end
$$;

\echo 'All SQL tests passed.'
