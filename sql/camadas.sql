create table if not exists cam_conta (
  conta text primary key, totp_enc text, totp_desde timestamptz, totp_passo bigint not null default 0,
  totp_novo_enc text, totp_novo_em timestamptz, exige_chave boolean not null default false, inatividade int not null default 0,
  mudou_em timestamptz not null default now());
create table if not exists cam_chaves (
  id bigserial primary key, conta text not null, tipo text not null check (tipo in ('yubikey','biometria')), credencial text not null unique,
  chave_publica text not null, contador bigint not null default 0, transportes jsonb not null default '[]', nome text not null, modelo text,
  aaguid text, original boolean not null default false, criada_em timestamptz not null default now(), usada_em timestamptz);
create index if not exists cam_chaves_conta on cam_chaves(conta);
create table if not exists cam_codigos (id bigserial primary key, conta text not null, hash text not null, usado_em timestamptz, unique (conta, hash));
create table if not exists cam_desafios (id text primary key, uso text not null, desafio text not null, conta text, ip text, vence timestamptz not null);
create table if not exists cam_etapas (id bigserial primary key, conta text not null, hash text not null unique, ip text, extra jsonb not null default '{}', erros int not null default 0, vence timestamptz not null);
create table if not exists cam_tentativas (id bigserial primary key, quem text not null, ip text, certo boolean not null, em timestamptz not null default now());
create index if not exists cam_tentativas_em on cam_tentativas(em desc);
create table if not exists cam_confirmadas (sessao text primary key, metodo text not null, em timestamptz not null default now());
create table if not exists cam_sessoes (
  id text primary key, conta text not null, metodo text not null, ip text, navegador text,
  criada_em timestamptz not null default now(), vista_em timestamptz not null default now(), vence timestamptz not null, encerrada_em timestamptz);
create index if not exists cam_sessoes_conta on cam_sessoes(conta);
