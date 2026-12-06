-- The same notes app, done carefully.
create table if not exists public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users on delete cascade,
  body text
);
alter table public.notes enable row level security;

create policy "owner reads" on public.notes
  for select to authenticated
  using ((select auth.uid()) = user_id);

create policy "owner writes" on public.notes
  for all to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- Blog posts anyone may read; only the author may change them.
create table public.posts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,
  title text
);
alter table public.posts enable row level security;
create policy "public read" on public.posts for select using (true);
create policy "author edits" on public.posts
  for update to authenticated
  using ((select auth.uid()) = user_id);

-- Only the server touches this one, through the service key.
create table public.ledger (id bigint primary key, user_id uuid, amount integer);
revoke all on public.ledger from anon, authenticated;

-- A table in a schema the API doesn't expose.
create table private.secrets (id bigint primary key, user_id uuid);

create function public.touch() returns trigger as $$
begin
  new.updated_at = now(); -- create table public.fake (x int);
  return new;
end;
$$ language plpgsql;
