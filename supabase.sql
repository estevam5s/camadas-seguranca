-- Camadas de segurança (YubiKey, biometria, autenticador, códigos de recuperação).
-- Cole no SQL Editor do Supabase e rode uma vez. Pode rodar de novo sem estragar nada.
begin;

create table if not exists public.camadas (usuario text primary key, v int not null, doc jsonb not null, atualizado timestamptz not null default now());
create table if not exists public.camadas_sessoes (sessao text primary key, usuario text not null, v int not null, ate timestamptz not null);
-- ninguém além do servidor lê ou grava
alter table public.camadas enable row level security;
alter table public.camadas_sessoes enable row level security;
revoke all on public.camadas, public.camadas_sessoes from anon, authenticated;
grant all on public.camadas, public.camadas_sessoes to service_role;

-- Verdadeiro para quem não ligou camadas, ou já passou pela segunda etapa nesta sessão.
create or replace function public.camadas_ok() returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((
    select coalesce((u.raw_app_meta_data->>'camadas')::int, 0) = 0
        or exists (select 1 from public.camadas_sessoes s
                    where s.sessao = auth.jwt()->>'session_id' and s.usuario = u.id::text
                      and s.v = (u.raw_app_meta_data->>'camadas')::int and s.ate > now())
      from auth.users u where u.id = auth.uid()), true)
$$;
revoke all on function public.camadas_ok() from public;
grant execute on function public.camadas_ok() to authenticated, service_role;

-- Sem isto, quem tivesse só a senha poderia falar direto com o banco. A regra só restringe: não libera nada novo.
do $$ declare t text; begin
  for t in select tablename from pg_tables where schemaname = 'public' and rowsecurity and tablename not in ('camadas', 'camadas_sessoes') loop
    execute format('drop policy if exists camadas_exige on public.%I', t);
    execute format('create policy camadas_exige on public.%I as restrictive for all to authenticated using ((select public.camadas_ok())) with check ((select public.camadas_ok()))', t);
  end loop;
end $$;

notify pgrst, 'reload schema';
commit;
