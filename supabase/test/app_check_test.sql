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

-- The request.headers PostgREST sets for a request carrying p_token in
-- x-app-check and p_limited in x-app-check-limited-use; a null one is left out.
create function test.headers(p_token text, p_limited text default null) returns text language sql immutable as $$
  select jsonb_strip_nulls(jsonb_build_object('accept', '*/*', 'x-app-check', p_token,
                                              'x-app-check-limited-use', p_limited))::text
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
  assert current_setting('lock_timeout') = '0', 'the script resets its lock_timeout';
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
  assert (select relrowsecurity from pg_class where oid = 'app_check.challenges'::regclass),
         'rls on the challenges table';
  assert (select relrowsecurity from pg_class where oid = 'app_check.app_attest_keys'::regclass),
         'rls on the app_attest_keys table';
  assert (select relrowsecurity from pg_class where oid = 'app_check.request_counts'::regclass),
         'rls on the request_counts table';
  assert (select relrowsecurity from pg_class where oid = 'app_check.exchange_counts'::regclass),
         'rls on the exchange_counts table';
  assert (select reloptions from pg_class where oid = 'app_check.exchange_metrics'::regclass)
         = array['security_invoker=true'], 'the view runs with the reader''s privileges';
  assert (select provolatile from pg_proc where oid = 'app_check.verified()'::regprocedure) = 's',
         'verified() is stable';
end
$$;

\echo '== upgrade from before limited-use tokens: the column is added, the old issue_token dropped'
alter table app_check.tokens drop column limited_use;
drop function app_check.issue_token(text, text, interval, boolean);
drop function public.app_check_issue_token(text, text, interval, boolean);
create function app_check.issue_token(p_app_id text, p_platform text, p_ttl interval default '1 hour')
returns text language sql as $$ select 'old' $$;
create function public.app_check_issue_token(p_app_id text, p_platform text, p_ttl interval default '1 hour')
returns text language sql as $$ select 'old' $$;
\ir ../app_check.sql

do $$
begin
  assert (select count(*) from pg_proc where proname in ('issue_token', 'app_check_issue_token')) = 2,
         'one issue_token and one wrapper, the new ones';
  assert (select attnotnull from pg_attribute
           where attrelid = 'app_check.tokens'::regclass and attname = 'limited_use'),
         'tokens has limited_use again';
  perform test.act_as('service_role');
  assert public.app_check_issue_token('com.example.app', 'android') <> 'old',
         'a call without p_limited_use is not ambiguous';
  perform test.act_as('postgres');
end
$$;

\echo '== permissions'
do $$
declare
  who  text;
  fn   text;
  tbl  text;
  priv text;
begin
  foreach fn in array array['app_check.issue_token(text, text, interval, boolean)',
                            'app_check.issue_challenge()',
                            'app_check.consume_challenge(text)',
                            'app_check.store_app_attest_key(bytea, text, bytea)',
                            'app_check.app_attest_key(bytea)',
                            'app_check.update_app_attest_counter(bytea, bigint)',
                            'app_check.count_request(bytea)',
                            'app_check.count_exchange(text, text, text)',
                            'public.app_check_issue_token(text, text, interval, boolean)',
                            'public.app_check_issue_challenge()',
                            'public.app_check_consume_challenge(text)',
                            'public.app_check_store_app_attest_key(bytea, text, bytea)',
                            'public.app_check_app_attest_key(bytea)',
                            'public.app_check_update_app_attest_counter(bytea, bigint)',
                            'public.app_check_count_request(bytea)',
                            'public.app_check_count_exchange(text, text, text)'] loop
    assert has_function_privilege('service_role', fn, 'execute'), 'service_role runs ' || fn;
    foreach who in array array['public', 'anon', 'authenticated'] loop
      assert not has_function_privilege(who, fn, 'execute'), who || ' cannot run ' || fn;
    end loop;
  end loop;
  foreach who in array array['anon', 'authenticated', 'service_role'] loop
    assert has_function_privilege(who, 'app_check.consume()', 'execute'), who || ' runs consume()';
    assert has_function_privilege(who, 'public.app_check_consume()', 'execute'), who || ' runs app_check_consume()';
  end loop;
  assert not has_function_privilege('public', 'app_check.consume()', 'execute'), 'public cannot run consume()';
  assert not has_function_privilege('public', 'public.app_check_consume()', 'execute'),
         'public cannot run app_check_consume()';
  foreach who in array array['anon', 'authenticated'] loop
    assert has_function_privilege(who, 'app_check.verified()', 'execute'), who || ' runs verified()';
    foreach tbl in array array['app_check.tokens', 'app_check.challenges', 'app_check.app_attest_keys',
                               'app_check.request_counts', 'app_check.exchange_counts',
                               'app_check.exchange_metrics'] loop
      foreach priv in array array['select', 'insert', 'update', 'delete', 'truncate'] loop
        assert not has_table_privilege(who, tbl, priv), who || ' ' || priv || ' on ' || tbl;
      end loop;
    end loop;
  end loop;
  assert has_function_privilege('service_role', 'app_check.verified()', 'execute'),
         'service_role runs verified()';
  assert not has_table_privilege('service_role', 'app_check.tokens', 'select'),
         'service_role goes through issue_token, not the table';
  assert not has_table_privilege('service_role', 'app_check.challenges', 'select'),
         'service_role goes through the challenge functions, not the table';
  assert not has_table_privilege('service_role', 'app_check.app_attest_keys', 'select'),
         'service_role goes through the key functions, not the table';
  assert not has_table_privilege('service_role', 'app_check.request_counts', 'select'),
         'service_role goes through count_request(), not the table';
  assert not has_table_privilege('service_role', 'app_check.exchange_counts', 'select'),
         'service_role goes through count_exchange(), not the table';
  assert not has_table_privilege('service_role', 'app_check.exchange_metrics', 'select'),
         'the metrics are read in Studio, not through an API role';
end
$$;

do $$
declare
  who text;
begin
  foreach who in array array['anon', 'authenticated'] loop
    perform test.act_as(who);
    perform test.expect_error('select * from app_check.tokens', '42501');
    perform test.expect_error('select * from app_check.challenges', '42501');
    perform test.expect_error($q$select app_check.issue_token('com.example.app', 'android')$q$, '42501');
    perform test.expect_error($q$select public.app_check_issue_token('com.example.app', 'android')$q$, '42501');
    perform test.expect_error('select app_check.issue_challenge()', '42501');
    perform test.expect_error('select public.app_check_issue_challenge()', '42501');
    perform test.expect_error($q$select app_check.consume_challenge('x')$q$, '42501');
    perform test.expect_error($q$select public.app_check_consume_challenge('x')$q$, '42501');
    perform test.expect_error('select * from app_check.app_attest_keys', '42501');
    perform test.expect_error($q$select app_check.store_app_attest_key('\x01', 'a', '\x02')$q$, '42501');
    perform test.expect_error($q$select public.app_check_store_app_attest_key('\x01', 'a', '\x02')$q$, '42501');
    perform test.expect_error($q$select * from app_check.app_attest_key('\x01')$q$, '42501');
    perform test.expect_error($q$select * from public.app_check_app_attest_key('\x01')$q$, '42501');
    perform test.expect_error($q$select app_check.update_app_attest_counter('\x01', 1)$q$, '42501');
    perform test.expect_error($q$select public.app_check_update_app_attest_counter('\x01', 1)$q$, '42501');
    perform test.expect_error('select * from app_check.request_counts', '42501');
    perform test.expect_error($q$select app_check.count_request('\x01')$q$, '42501');
    perform test.expect_error($q$select public.app_check_count_request('\x01')$q$, '42501');
    perform test.expect_error('select * from app_check.exchange_counts', '42501');
    perform test.expect_error('select * from app_check.exchange_metrics', '42501');
    perform test.expect_error($q$select app_check.count_exchange('ios', '1.0', 'verified')$q$, '42501');
    perform test.expect_error($q$select public.app_check_count_exchange('ios', '1.0', 'verified')$q$, '42501');
  end loop;
  perform test.act_as('postgres');
end
$$;

\echo '== the public wrappers run as the caller: granting one to anon by mistake gives nothing'
do $$
begin
  grant execute on function public.app_check_issue_token(text, text, interval, boolean) to anon;
  perform test.act_as('anon');
  perform test.expect_error($q$select public.app_check_issue_token('com.example.app', 'android')$q$, '42501');
  perform test.act_as('postgres');
  revoke execute on function public.app_check_issue_token(text, text, interval, boolean) from anon;
end
$$;

\echo '== the metrics view runs as the reader: granting it to anon by mistake gives nothing'
do $$
begin
  grant select on app_check.exchange_metrics to anon;
  perform test.act_as('anon');
  perform test.expect_error('select * from app_check.exchange_metrics', '42501');
  perform test.act_as('postgres');
  revoke select on app_check.exchange_metrics from anon;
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
  assert app_check.issue_token('app.example.com', 'web') <> v_token, 'web is a platform';

  perform test.expect_error($q$select app_check.issue_token(null, 'android')$q$, '22023');
  perform test.expect_error($q$select app_check.issue_token('', 'android')$q$, '22023');
  perform test.expect_error($q$select app_check.issue_token('com.example.app', 'windows')$q$, '22023');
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

\echo '== app_check_issue_token(): what the Edge Function calls, a token verified() accepts'
do $$
declare
  v_token text;
begin
  perform test.act_as('service_role');
  v_token := public.app_check_issue_token('com.example.app', 'ios');
  perform test.expect_error($q$select public.app_check_issue_token('com.example.app', 'windows')$q$, '22023');
  perform test.act_as('postgres');
  assert (select count(*) from app_check.tokens
           where token_hash = sha256(convert_to(v_token, 'UTF8'))
             and platform = 'ios' and expires_at = now() + interval '1 hour') = 1,
         'one row, valid for the default hour';

  perform test.act_as('anon', test.headers(v_token));
  assert app_check.verified(), 'the token is accepted';
  perform test.act_as('postgres');
end
$$;

\echo '== the debug platform: a token verified() accepts, revoked by platform'
do $$
declare
  v_token text;
begin
  perform test.act_as('service_role');
  v_token := public.app_check_issue_token('debug', 'debug');
  perform test.act_as('postgres');
  assert (select count(*) from app_check.tokens
           where token_hash = sha256(convert_to(v_token, 'UTF8'))
             and app_id = 'debug' and platform = 'debug') = 1,
         'one debug row';

  perform test.act_as('anon', test.headers(v_token));
  assert app_check.verified(), 'a debug token is accepted';
  perform test.act_as('postgres');

  delete from app_check.tokens where platform = 'debug';
  perform test.act_as('anon', test.headers(v_token));
  assert not app_check.verified(), 'deleting the debug platform revokes it';
  perform test.act_as('postgres');
end
$$;

\echo '== challenges: stored hashed, valid 5 minutes, accepted exactly once'
do $$
declare
  v_challenge text;
  v_expired   text;
begin
  perform test.act_as('service_role');
  v_challenge := public.app_check_issue_challenge();
  v_expired := public.app_check_issue_challenge();
  perform test.act_as('postgres');

  assert v_challenge ~ '^[A-Za-z0-9_-]{43}$', format('a 43-character base64url challenge, got %s', v_challenge);
  assert v_challenge <> v_expired, 'challenges differ';
  assert (select count(*) from app_check.challenges
           where challenge_hash = sha256(convert_to(v_challenge, 'UTF8'))
             and expires_at = now() + interval '5 minutes') = 1,
         'one row, its hash, valid for 5 minutes';
  update app_check.challenges set expires_at = now() - interval '1 second'
   where challenge_hash = sha256(convert_to(v_expired, 'UTF8'));

  perform test.act_as('service_role');
  -- Refused values first: they must not use up the real one.
  assert not public.app_check_consume_challenge(rpad('forged', 43, '_')), 'a wrong value';
  assert not public.app_check_consume_challenge(encode(sha256(convert_to(v_challenge, 'UTF8')), 'hex')),
         'the stored hash is not a challenge';
  assert not public.app_check_consume_challenge(''), 'empty';
  assert not public.app_check_consume_challenge(null), 'null';
  assert not public.app_check_consume_challenge(v_expired), 'an expired challenge';
  assert public.app_check_consume_challenge(v_challenge), 'the challenge, the first time';
  assert not public.app_check_consume_challenge(v_challenge), 'the same challenge, a second time';
  perform test.act_as('postgres');
end
$$;

\echo '== two concurrent consumes of one challenge: only the first gets true'
create extension dblink;
do $$
declare
  v_conn      text := format('host=127.0.0.1 dbname=%s user=%s', current_database(), current_user);
  v_challenge text;
  v_consume   text;
  v_pid       int;
begin
  perform dblink_connect('first', v_conn);
  perform dblink_connect('second', v_conn);
  -- Issued and committed on its own connection, so both sessions see it.
  select c into v_challenge from dblink('first', 'select app_check.issue_challenge()') as t(c text);
  v_consume := format('select public.app_check_consume_challenge(%L)', v_challenge);
  perform dblink_exec('first', 'set role service_role');
  perform dblink_exec('second', 'set role service_role');

  -- The first consume gets true and holds its transaction open.
  perform dblink_exec('first', 'begin');
  assert (select ok from dblink('first', v_consume) as t(ok boolean)), 'the first consume';

  -- The second starts before the first commits and waits for its row lock.
  select pid into v_pid from dblink('second', 'select pg_backend_pid()') as t(pid int);
  perform dblink_send_query('second', v_consume);
  for i in 1..500 loop
    exit when cardinality(pg_blocking_pids(v_pid)) > 0;
    perform pg_sleep(0.01);
  end loop;
  assert cardinality(pg_blocking_pids(v_pid)) > 0, 'the second consume waits for the first';

  perform dblink_exec('first', 'commit');
  assert not (select ok from dblink_get_result('second') as t(ok boolean)), 'the second consume';
  perform dblink_disconnect('first');
  perform dblink_disconnect('second');
end
$$;

\echo '== limited-use tokens: consume() accepts each once from x-app-check-limited-use, verified() never'
do $$
declare
  v_normal  text := app_check.issue_token('com.example.app', 'android');
  v_limited text;
  v_expired text;
begin
  perform test.act_as('service_role');
  v_limited := public.app_check_issue_token('com.example.app', 'ios', interval '5 minutes', true);
  v_expired := public.app_check_issue_token('com.example.app', 'ios', interval '5 minutes', true);
  perform test.act_as('postgres');
  assert (select count(*) from app_check.tokens
           where token_hash = sha256(convert_to(v_limited, 'UTF8'))
             and limited_use and expires_at = now() + interval '5 minutes') = 1,
         'one limited-use row, valid for 5 minutes';
  assert not (select limited_use from app_check.tokens where token_hash = sha256(convert_to(v_normal, 'UTF8'))),
         'tokens are not limited-use by default';
  update app_check.tokens set expires_at = now() - interval '1 second'
   where token_hash = sha256(convert_to(v_expired, 'UTF8'));

  perform test.act_as('anon', test.headers(v_limited));
  assert not app_check.verified(), 'verified() refuses a limited-use token';
  -- Refused values first: they must not use up the real one.
  assert not app_check.consume(), 'a limited-use token in x-app-check';
  perform test.act_as('anon', test.headers(null, v_normal));
  assert not app_check.consume(), 'a normal token';
  perform test.act_as('anon', test.headers(v_normal));
  assert app_check.verified(), 'the normal token is left as it is';
  perform test.act_as('anon', test.headers(null, v_expired));
  assert not app_check.consume(), 'an expired limited-use token';
  perform test.act_as('anon', test.headers(null, rpad('forged', 43, '_')));
  assert not app_check.consume(), 'a forged token';
  perform test.act_as('anon', test.headers(null, encode(sha256(convert_to(v_limited, 'UTF8')), 'hex')));
  assert not app_check.consume(), 'the stored hash is not a token';
  perform test.act_as('anon', test.headers(v_normal));
  assert not app_check.consume(), 'no x-app-check-limited-use header';
  perform test.act_as('anon', '{"x-app-check-limited-use": ');
  assert not app_check.consume(), 'request.headers not JSON';
  perform test.act_as('anon');
  assert not app_check.consume(), 'request.headers empty';

  -- A GET request, which PostgREST runs read-only: an error, not an answer.
  perform test.act_as('anon', test.headers(null, v_limited));
  begin
    perform set_config('transaction_read_only', 'on', true);
    perform app_check.consume();
    raise exception 'consume() answered in a read-only transaction';
  exception when read_only_sql_transaction then
    null;
  end;

  -- What the app sends: its normal token, and the limited-use one next to it.
  perform test.act_as('authenticated', test.headers(v_normal, v_limited));
  assert app_check.verified(), 'verified() accepts the normal token in the same request';
  assert app_check.consume(), 'the limited-use token, the first time';
  assert not app_check.consume(), 'the same token, a second time';
  assert app_check.verified(), 'the normal token still works';
  perform test.act_as('postgres');
  assert not exists (select 1 from app_check.tokens where token_hash = sha256(convert_to(v_limited, 'UTF8'))),
         'its row is gone';
end
$$;

\echo '== two concurrent consumes of one limited-use token: only the first gets true'
do $$
declare
  v_conn    text := format('host=127.0.0.1 dbname=%s user=%s', current_database(), current_user);
  v_limited text;
  v_pid     int;
  c         text;
begin
  perform dblink_connect('first', v_conn);
  perform dblink_connect('second', v_conn);
  -- Issued and committed on its own connection, so both sessions see it.
  select t into v_limited
    from dblink('first', $q$select app_check.issue_token('com.example.app', 'android', '5 minutes', true)$q$)
      as r(t text);
  -- Both requests carry it, as PostgREST would set it.
  foreach c in array array['first', 'second'] loop
    perform dblink_exec(c, format('set request.headers = %L', test.headers(null, v_limited)));
    perform dblink_exec(c, 'set role anon');
  end loop;

  perform dblink_exec('first', 'begin');
  assert (select ok from dblink('first', 'select app_check.consume()') as t(ok boolean)), 'the first consume';

  select pid into v_pid from dblink('second', 'select pg_backend_pid()') as t(pid int);
  perform dblink_send_query('second', 'select app_check.consume()');
  for i in 1..500 loop
    exit when cardinality(pg_blocking_pids(v_pid)) > 0;
    perform pg_sleep(0.01);
  end loop;
  assert cardinality(pg_blocking_pids(v_pid)) > 0, 'the second consume waits for the first';

  perform dblink_exec('first', 'commit');
  assert not (select ok from dblink_get_result('second') as t(ok boolean)), 'the second consume';
  perform dblink_disconnect('first');
  perform dblink_disconnect('second');
end
$$;

\echo '== a sensitive call: verified() still works in it, and only an error after consume() keeps the token'
create table public.coupons (code text primary key, redeemed boolean not null default false);
alter table public.coupons enable row level security;
create policy "anyone" on public.coupons to anon using (true);
create policy "app check" on public.coupons as restrictive to anon using ((select app_check.verified()));
insert into public.coupons values ('RIGHT');

-- The recipe in docs/recipes.md, without auth.uid(): after consume(), failure is a
-- return value.
create function public.redeem_coupon(p_code text) returns boolean language plpgsql as $$
begin
  if not app_check.consume() then
    raise exception 'limited-use App Check token required' using errcode = '42501';
  end if;
  update public.coupons set redeemed = true where code = p_code and not redeemed;
  return found;
end
$$;

-- What docs/recipes.md warns against: an error after consume().
create function public.redeem_coupon_raising(p_code text) returns void language plpgsql as $$
begin
  if not public.redeem_coupon(p_code) then
    raise exception 'invalid coupon';
  end if;
end
$$;

-- docs/recipes.md's way out of an error the body cannot avoid: catch it.
create function public.add_coupon(p_code text) returns boolean language plpgsql as $$
begin
  if not app_check.consume() then
    raise exception 'limited-use App Check token required' using errcode = '42501';
  end if;
  begin
    insert into public.coupons (code) values (p_code);
    return true;
  exception when others then
    return false;
  end;
end
$$;

do $$
declare
  v_normal text := app_check.issue_token('com.example.app', 'android');
  v_limited text[] := array(select app_check.issue_token('com.example.app', 'android', interval '5 minutes', true)
                              from generate_series(1, 3));
begin
  -- expect_error rolls the call back, as PostgREST does a failed RPC. P0001,
  -- not 42501: both calls got past consume() with the same token.
  perform test.act_as('anon', test.headers(v_normal, v_limited[1]));
  perform test.expect_error($q$select public.redeem_coupon_raising('GUESS1')$q$, 'P0001');
  perform test.expect_error($q$select public.redeem_coupon_raising('GUESS2')$q$, 'P0001');

  assert not public.redeem_coupon('GUESS3'), 'a wrong code is false';
  perform test.expect_error($q$select public.redeem_coupon('RIGHT')$q$, '42501');

  perform test.act_as('anon', test.headers(v_normal, v_limited[2]));
  assert public.redeem_coupon('RIGHT'), 'the right code, under a policy that needs verified()';

  perform test.act_as('anon', test.headers(v_normal, v_limited[3]));
  assert not public.add_coupon('RIGHT'), 'a duplicate code is false, not an error';
  perform test.expect_error($q$select public.add_coupon('OTHER')$q$, '42501');

  perform test.act_as('postgres');
  assert (select redeemed from public.coupons where code = 'RIGHT'), 'redeemed';
  assert (select count(*) from public.coupons) = 1, 'nothing added';
end
$$;

\echo '== App Attest keys: stored once with counter 0, counter only moves forward'
do $$
declare
  v_key   bytea := sha256('public key one');
  v_other bytea := sha256('another key');
begin
  perform test.act_as('service_role');
  assert public.app_check_store_app_attest_key(v_key, 'TEAMID.com.example.app', '\x04aa'),
         'the attested key is stored';
  assert (select count(*) from public.app_check_app_attest_key(v_other)) = 0, 'an unknown key: no row';
  assert (select row(public_key, counter)::text from public.app_check_app_attest_key(v_key))
         = row('\x04aa'::bytea, 0::bigint)::text, 'the key, counter 0';

  assert public.app_check_update_app_attest_counter(v_key, 1), 'counter 0 -> 1';
  assert not public.app_check_update_app_attest_counter(v_key, 1), 'the same counter again';
  assert not public.app_check_update_app_attest_counter(v_key, 0), 'a lower counter';
  assert not public.app_check_update_app_attest_counter(v_key, null), 'null';
  assert not public.app_check_update_app_attest_counter(v_other, 5), 'an unknown key';
  assert public.app_check_update_app_attest_counter(v_key, 4294967295), 'up to the largest uint32';

  -- A second attestation of the same key id must not reset the counter.
  assert not public.app_check_store_app_attest_key(v_key, 'TEAMID.com.example.other', '\x04bb'),
         'a stored key is not replaced';
  assert (select row(public_key, counter)::text from public.app_check_app_attest_key(v_key))
         = row('\x04aa'::bytea, 4294967295::bigint)::text, 'same key, counter kept';
  perform test.act_as('postgres');
  assert (select app_id from app_check.app_attest_keys where key_id = v_key) = 'TEAMID.com.example.app',
         'the app id is kept too';
end
$$;

\echo '== two concurrent counter updates to the same value: only the first gets true'
do $$
declare
  v_conn   text := format('host=127.0.0.1 dbname=%s user=%s', current_database(), current_user);
  v_update text := format('select public.app_check_update_app_attest_counter(%L, 7)', sha256('concurrent key'));
  v_pid    int;
begin
  perform dblink_connect('first', v_conn);
  perform dblink_connect('second', v_conn);
  -- Stored and committed on its own connection, so both sessions see it.
  assert (select ok from dblink('first', format('select app_check.store_app_attest_key(%L, %L, %L)',
                                 sha256('concurrent key'), 'TEAMID.com.example.app', '\x04'::bytea))
                     as t(ok boolean)), 'the key is stored';
  perform dblink_exec('first', 'set role service_role');
  perform dblink_exec('second', 'set role service_role');

  perform dblink_exec('first', 'begin');
  assert (select ok from dblink('first', v_update) as t(ok boolean)), 'the first update';

  select pid into v_pid from dblink('second', 'select pg_backend_pid()') as t(pid int);
  perform dblink_send_query('second', v_update);
  for i in 1..500 loop
    exit when cardinality(pg_blocking_pids(v_pid)) > 0;
    perform pg_sleep(0.01);
  end loop;
  assert cardinality(pg_blocking_pids(v_pid)) > 0, 'the second update waits for the first';

  perform dblink_exec('first', 'commit');
  assert not (select ok from dblink_get_result('second') as t(ok boolean)), 'the second update';
  perform dblink_disconnect('first');
  perform dblink_disconnect('second');
end
$$;

\echo '== request counts: one per address and minute, a new minute starts again'
do $$
declare
  v_ip    bytea := sha256('address one');
  v_other bytea := sha256('address two');
begin
  perform test.act_as('service_role');
  assert public.app_check_count_request(v_ip) = 1, 'the first request this minute';
  assert public.app_check_count_request(v_ip) = 2, 'the second';
  assert public.app_check_count_request(v_other) = 1, 'another address counts on its own';
  assert public.app_check_count_request(v_ip) = 3, 'the third';
  perform test.act_as('postgres');
  assert (select array_agg(row(minute, requests)::text) from app_check.request_counts where ip_hash = v_ip)
         = array[row(date_trunc('minute', now()), 3)::text], 'one row: this minute, 3 requests';

  -- The minute is over: the next request starts a new count.
  update app_check.request_counts set minute = minute - interval '1 minute' where ip_hash = v_ip;
  perform test.act_as('service_role');
  assert public.app_check_count_request(v_ip) = 1, 'the first request of the next minute';
  perform test.act_as('postgres');
  assert (select count(*) from app_check.request_counts where ip_hash = v_ip) = 2, 'one row per minute';
end
$$;

\echo '== two concurrent first requests from one address: 1 and 2, none lost'
do $$
declare
  v_conn  text := format('host=127.0.0.1 dbname=%s user=%s', current_database(), current_user);
  v_count text := format('select public.app_check_count_request(%L)', sha256('concurrent address'));
  v_pid   int;
begin
  -- Both requests must fall in the same minute.
  if extract(second from clock_timestamp()) > 55 then
    perform pg_sleep(60 - extract(second from clock_timestamp()));
  end if;
  perform dblink_connect('first', v_conn);
  perform dblink_connect('second', v_conn);
  perform dblink_exec('first', 'set role service_role');
  perform dblink_exec('second', 'set role service_role');

  -- The first inserts this minute's row and holds its transaction open.
  perform dblink_exec('first', 'begin');
  assert (select n from dblink('first', v_count) as t(n int)) = 1, 'the first request';

  -- The second conflicts with that row and waits for the first to commit.
  select pid into v_pid from dblink('second', 'select pg_backend_pid()') as t(pid int);
  perform dblink_send_query('second', v_count);
  for i in 1..500 loop
    exit when cardinality(pg_blocking_pids(v_pid)) > 0;
    perform pg_sleep(0.01);
  end loop;
  assert cardinality(pg_blocking_pids(v_pid)) > 0, 'the second request waits for the first';

  perform dblink_exec('first', 'commit');
  assert (select n from dblink_get_result('second') as t(n int)) = 2, 'the second request';
  perform dblink_disconnect('first');
  perform dblink_disconnect('second');
end
$$;

\echo '== exchange counts: one per hour, platform, app version and verdict; the view adds shares'
do $$
begin
  perform test.act_as('service_role');
  assert public.app_check_count_exchange('android', '42', 'verified') = 1, 'the first verified exchange';
  assert public.app_check_count_exchange('android', '42', 'verified') = 2, 'the second';
  assert public.app_check_count_exchange('android', '42', 'verified') = 3, 'the third';
  assert public.app_check_count_exchange('android', '41', 'rejected:device_not_trusted') = 1,
         'another version and verdict count on their own';
  assert public.app_check_count_exchange('ios', 'unknown', 'unavailable') = 1, 'another platform too';
  perform test.act_as('postgres');

  assert (select array_agg(row(app_version, verdict, exchanges, percent)::text order by verdict)
            from app_check.exchange_metrics where platform = 'android')
         = array[row('41', 'rejected:device_not_trusted', 1, 25.0)::text,
                 row('42', 'verified', 3, 75.0)::text],
         'android this hour: 3 verified and 1 rejected, 75% and 25%';
  assert (select percent from app_check.exchange_metrics where platform = 'ios') = 100.0,
         'shares are per platform';
  assert (select bool_and(hour = date_trunc('hour', now())) from app_check.exchange_counts),
         'counted in the current hour';

  -- The hour is over: the next exchange starts a new count.
  update app_check.exchange_counts set hour = hour - interval '1 hour' where platform = 'android';
  perform test.act_as('service_role');
  assert public.app_check_count_exchange('android', '42', 'verified') = 1, 'the first of the next hour';
  perform test.act_as('postgres');
  assert (select count(*) from app_check.exchange_counts where platform = 'android' and verdict = 'verified') = 2,
         'one row per hour';
end
$$;

\echo '== two concurrent first exchanges with the same labels: 1 and 2, none lost'
do $$
declare
  v_conn  text := format('host=127.0.0.1 dbname=%s user=%s', current_database(), current_user);
  v_count text := $q$select public.app_check_count_exchange('debug', 'concurrent', 'debug')$q$;
  v_pid   int;
begin
  -- Both exchanges must fall in the same hour.
  if extract(minute from clock_timestamp()) = 59 and extract(second from clock_timestamp()) > 55 then
    perform pg_sleep(60 - extract(second from clock_timestamp()));
  end if;
  perform dblink_connect('first', v_conn);
  perform dblink_connect('second', v_conn);
  perform dblink_exec('first', 'set role service_role');
  perform dblink_exec('second', 'set role service_role');

  -- The first inserts this hour's row and holds its transaction open.
  perform dblink_exec('first', 'begin');
  assert (select n from dblink('first', v_count) as t(n int)) = 1, 'the first exchange';

  -- The second conflicts with that row and waits for the first to commit.
  select pid into v_pid from dblink('second', 'select pg_backend_pid()') as t(pid int);
  perform dblink_send_query('second', v_count);
  for i in 1..500 loop
    exit when cardinality(pg_blocking_pids(v_pid)) > 0;
    perform pg_sleep(0.01);
  end loop;
  assert cardinality(pg_blocking_pids(v_pid)) > 0, 'the second exchange waits for the first';

  perform dblink_exec('first', 'commit');
  assert (select n from dblink_get_result('second') as t(n int)) = 2, 'the second exchange';
  perform dblink_disconnect('first');
  perform dblink_disconnect('second');
end
$$;

\echo '== the cleanup job deletes expired tokens, challenges, past minutes'' counts and exchange counts over 90 days old only'
do $$
declare
  v_valid     text := app_check.issue_token('com.example.app', 'android');
  v_challenge text := app_check.issue_challenge();
begin
  perform app_check.count_exchange('android', '89 days', 'verified');
  perform app_check.count_exchange('android', '91 days', 'verified');
  update app_check.exchange_counts set hour = hour - (app_version::interval) where app_version like '% days';
  perform app_check.count_request(sha256('this minute'));
  perform app_check.count_request(sha256('an hour ago'));
  update app_check.request_counts set minute = minute - interval '1 hour'
   where ip_hash = sha256('an hour ago');
  perform app_check.issue_challenge();
  update app_check.tokens set expires_at = now() - interval '1 second'
   where token_hash <> sha256(convert_to(v_valid, 'UTF8'));
  update app_check.challenges set expires_at = now() - interval '1 second'
   where challenge_hash <> sha256(convert_to(v_challenge, 'UTF8'));
  execute (select command from cron.job where jobname = 'app-check-delete-expired');
  assert (select array_agg(token_hash) from app_check.tokens) = array[sha256(convert_to(v_valid, 'UTF8'))],
         'only the valid token is left';
  assert (select array_agg(challenge_hash) from app_check.challenges)
         = array[sha256(convert_to(v_challenge, 'UTF8'))],
         'only the valid challenge is left';
  assert not exists (select 1 from app_check.request_counts where minute < date_trunc('minute', now())),
         'no count of a past minute is left';
  assert exists (select 1 from app_check.request_counts where ip_hash = sha256('this minute')),
         'this minute''s count is kept';
  assert not exists (select 1 from app_check.exchange_counts where hour < now() - interval '90 days'),
         'no exchange count over 90 days old is left';
  assert exists (select 1 from app_check.exchange_counts where app_version = '89 days'),
         'an 89-day-old exchange count is kept';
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

\echo '== app_check_verified(): verified() over the Data API, for requireAppCheck()'
do $$
declare
  v_token text := app_check.issue_token('com.example.app', 'android');
  who     text;
begin
  assert (select provolatile from pg_proc where oid = 'public.app_check_verified()'::regprocedure) = 's',
         'app_check_verified() is stable';
  assert not (select prosecdef from pg_proc where oid = 'public.app_check_verified()'::regprocedure),
         'app_check_verified() runs as the caller';
  assert not has_function_privilege('public', 'public.app_check_verified()', 'execute'),
         'public cannot run app_check_verified()';
  foreach who in array array['anon', 'authenticated', 'service_role'] loop
    assert has_function_privilege(who, 'public.app_check_verified()', 'execute'),
           who || ' runs app_check_verified()';
    perform test.act_as(who, test.headers(v_token));
    assert public.app_check_verified(), who || ': valid token';
    perform test.act_as(who, test.headers(rpad('forged', 43, '_')));
    assert not public.app_check_verified(), who || ': forged token';
    perform test.act_as(who, '{"accept": "*/*"}');
    assert not public.app_check_verified(), who || ': no x-app-check header';
    perform test.act_as(who, '{"x-app-check": ');
    assert not public.app_check_verified(), who || ': request.headers not JSON';
  end loop;
  perform test.act_as('postgres');
  update app_check.tokens set expires_at = now() - interval '1 second'
   where token_hash = sha256(convert_to(v_token, 'UTF8'));
  perform test.act_as('anon', test.headers(v_token));
  assert not public.app_check_verified(), 'expired token';
  perform test.act_as('postgres');
end
$$;

\echo '== app_check_consume(): consume() over the Data API, for requireAppCheck(req, { consume: true })'
do $$
declare
  v_limited text := app_check.issue_token('com.example.app', 'android', interval '5 minutes', true);
begin
  assert (select provolatile from pg_proc where oid = 'public.app_check_consume()'::regprocedure) = 'v',
         'app_check_consume() is volatile';
  assert not (select prosecdef from pg_proc where oid = 'public.app_check_consume()'::regprocedure),
         'app_check_consume() runs as the caller';
  perform test.act_as('anon', test.headers(null, v_limited));
  assert public.app_check_consume(), 'the limited-use token, the first time';
  assert not public.app_check_consume(), 'a second time';
  perform test.act_as('postgres');
end
$$;

\echo 'All SQL tests passed.'
