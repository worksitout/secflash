-- A small notes app, the way an AI tool often leaves it.
create table public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users not null,
  body text
);

create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,
  total integer
);
alter table public.invoices enable row level security;

create policy "everyone" on public.invoices
  for all to anon, authenticated
  using (true)
  with check (true);

create table public.audit_log (
  id bigint primary key,
  note text
);
alter table public.audit_log enable row level security;
