-- Teste do supabase.sql num Postgres comum: psql -v ON_ERROR_STOP=1 -f preparo -f supabase.sql -f isto
\set ON_ERROR_STOP 1
insert into auth.users values ('00000000-0000-0000-0000-000000000001','{}'),('00000000-0000-0000-0000-000000000002','{"camadas":3}');
insert into public.nota values (1,'00000000-0000-0000-0000-000000000001'),(2,'00000000-0000-0000-0000-000000000002');
insert into public.camadas_sessoes values ('boa','00000000-0000-0000-0000-000000000002',3,now()+interval '1 h'),('velha','00000000-0000-0000-0000-000000000002',2,now()+interval '1 h'),('vencida','00000000-0000-0000-0000-000000000002',3,now()-interval '1 h');
set role authenticated;
select set_config('t.u','00000000-0000-0000-0000-000000000001',false), set_config('t.s','x',false); select 'sem camadas: 1 =' t, count(*) from public.nota;
select set_config('t.u','00000000-0000-0000-0000-000000000002',false), set_config('t.s','x',false); select 'com camadas, sem etapa: 0 =' t, count(*) from public.nota;
select set_config('t.s','boa',false); select 'com etapa: 1 =' t, count(*) from public.nota;
select set_config('t.s','velha',false); select 'versão velha: 0 =' t, count(*) from public.nota;
select set_config('t.s','vencida',false); select 'vencida: 0 =' t, count(*) from public.nota;
