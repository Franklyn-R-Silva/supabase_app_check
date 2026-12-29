-- The table of example/README.md.
create table public.notes (id bigint generated always as identity primary key, text text not null);
alter table public.notes enable row level security;
grant select on public.notes to anon;
create policy "notes need app check" on public.notes
  for select to anon
  using ((select app_check.verified()));
insert into public.notes (text) values ('This row needs App Check.');
