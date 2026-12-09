-- DURAN MOTOS V32: facturación electrónica ARCA (WSFEv1).
-- Aditivo: crea tablas nuevas. No modifica ni borra dm_invoices ni ninguna tabla existente.

-- Ticket de acceso WSAA (lo usa solo la función del servidor; el navegador no lo ve)
create table if not exists public.dm_arca_ta (
  env text primary key check (env in ('homo','prod')),
  token text not null,
  sign text not null,
  expires_at timestamptz not null,
  updated_at timestamptz not null default now()
);
alter table public.dm_arca_ta enable row level security;
revoke all on public.dm_arca_ta from anon, authenticated;

-- Comprobantes autorizados por ARCA (CAE)
create table if not exists public.dm_arca_comprobantes (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  env text not null,
  sale_id text,
  cbte_tipo int not null,
  pto_vta int not null,
  cbte_nro bigint not null,
  cbte_fch text not null,
  doc_tipo int not null,
  doc_nro text not null,
  cond_iva_receptor int,
  imp_total numeric not null,
  imp_neto numeric not null,
  imp_iva numeric not null,
  cae text not null,
  cae_vto text not null,
  user_email text,
  data jsonb not null default '{}'::jsonb,
  unique (env, pto_vta, cbte_tipo, cbte_nro)
);
create unique index if not exists dm_arca_sale_idx on public.dm_arca_comprobantes (env, sale_id) where sale_id is not null;
alter table public.dm_arca_comprobantes enable row level security;
revoke all on public.dm_arca_comprobantes from anon, authenticated;
grant select on public.dm_arca_comprobantes to authenticated;
drop policy if exists "usuarios leen comprobantes arca" on public.dm_arca_comprobantes;
create policy "usuarios leen comprobantes arca" on public.dm_arca_comprobantes
  for select to authenticated using (true);
