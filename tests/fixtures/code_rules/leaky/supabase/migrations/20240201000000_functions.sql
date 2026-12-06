-- Functions, a view, a grant and a role, the way an AI tool often leaves them.
create function public.delete_invoice(invoice_id uuid) returns void
  language plpgsql security definer
as $$
begin
  delete from public.invoices where id = invoice_id;
end;
$$;

create function public.find_rows(table_name text, term text) returns setof json
  language plpgsql
as $$
begin
  return query execute
    'select to_json(t) from ' || table_name || ' t where t.note like ''%' || term || '%''';
end;
$$;

create view public.audit_feed as
  select id, note from public.audit_log;

create policy "admins delete" on public.invoices
  for delete to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

create schema reports;
create table reports.monthly (id bigint primary key, total integer);
grant usage on schema reports to anon, authenticated;
grant all on all tables in schema reports to anon, authenticated;

alter role authenticated with bypassrls;
