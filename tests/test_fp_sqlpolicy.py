"""A policy created inside a DO block counts (the table isn't "RLS on, no policy"), a policy only
inside a function body still doesn't (it runs only when called), and dynamic SQL is left alone.

Uses: worker.jobs.code_rules.sqlpolicy. Used by: pytest.
"""

from worker.jobs.code_rules import sqlpolicy

TABLE = """
create table public.notes (id int primary key, user_id uuid);
alter table public.notes enable row level security;
"""

DO_BLOCK = """
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'notes') THEN
    CREATE POLICY "own notes" ON public.notes FOR SELECT USING (auth.uid() = user_id);
  END IF;
END
$$ LANGUAGE plpgsql;
"""


def _places(sql: str) -> list[tuple[str, str]]:
    return [(p.kind, p.what) for p in sqlpolicy.places(sqlpolicy.read([("a.sql", sql)]))]


def test_policy_inside_a_do_block_is_seen() -> None:
    assert _places(TABLE) == [("rls_no_policy", "table notes")]
    assert _places(TABLE + DO_BLOCK) == []


def test_do_block_with_language_first_and_line_numbers() -> None:
    sql = TABLE + "DO LANGUAGE plpgsql $body$ BEGIN\n  CREATE POLICY p ON public.notes\n"
    sql += "  FOR ALL USING (true);\nEND $body$;\n"
    tables = sqlpolicy.read([("a.sql", sql)])
    (policy,) = tables["notes"].policies
    assert policy.name == "p" and policy.line == 5
    assert [k for k, _ in _places(sql)] == ["rls_open"]  # open to everyone on an owned table


def test_function_bodies_and_dynamic_sql_stay_skipped() -> None:
    func = """
create function public.add_policy() returns void as $$
begin
  create policy "own" on public.notes for select using (auth.uid() = user_id);
end $$ language plpgsql;
"""
    assert _places(TABLE + func) == [("rls_no_policy", "table notes")]
    dynamic = """
DO $$ BEGIN
  EXECUTE 'CREATE POLICY own ON public.notes FOR SELECT USING (auth.uid() = user_id)';
END $$;
"""
    assert _places(TABLE + dynamic) == [("rls_no_policy", "table notes")]
