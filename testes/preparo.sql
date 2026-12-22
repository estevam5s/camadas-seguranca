create role anon; create role authenticated; create role service_role; create schema auth;
create table auth.users(id uuid primary key, raw_app_meta_data jsonb);
create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('t.u',true),'')::uuid $$;
create function auth.jwt() returns jsonb language sql stable as $$ select jsonb_build_object('session_id',current_setting('t.s',true)) $$;
grant usage on schema auth, public to authenticated; grant execute on all functions in schema auth to authenticated;
create table public.nota(id int, dono uuid); alter table public.nota enable row level security; grant select on public.nota to authenticated;
create policy dono on public.nota for select to authenticated using (dono = auth.uid());
