-- Functions, a view, grants and a role, done carefully.
create function public.owns_note(note_id uuid) returns boolean
  language sql security definer set search_path = ''
as $$
  select exists (
    select 1 from public.notes where id = note_id and user_id = (select auth.uid())
  );
$$;

-- Counts rows for the admin page: only the server may call it, and the name goes in with %I.
create function public.count_rows(table_name text) returns bigint
  language plpgsql security definer set search_path = ''
as $$
declare
  total bigint;
begin
  execute format('select count(*) from public.%I', table_name) into total;
  return total;
end;
$$;
revoke execute on function public.count_rows(text) from public, anon, authenticated;
grant execute on function public.count_rows(text) to service_role;

create view public.my_notes with (security_invoker = true) as
  select id, body from public.notes;

grant select, insert, update, delete on public.notes to authenticated;
grant select on public.posts to anon;

create role reporting nologin;
