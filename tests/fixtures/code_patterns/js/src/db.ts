// Fixture for the code pattern scan (not real code): SQL built from values, and safe forms.
// Uses: a db client. Used by: tests/test_code_patterns.py.
/* eslint-disable */
declare const db: { query(q: string, args?: unknown[]): Promise<unknown> }
declare function sql(parts: TemplateStringsArray, ...values: unknown[]): string

export async function findUser(id: string) {
  await db.query(`SELECT * FROM users WHERE id = ${id}`)
  await db.query('SELECT * FROM users WHERE id = $1', [id]) // fine: parameter
  await db.query(sql`SELECT * FROM users WHERE id = ${id}`) // fine: tagged template
}

export function buildQuery(name: string): string {
  return "SELECT name FROM accounts WHERE owner = '" + name + "'"
}

export function label(n: number): string {
  return `Select ${n} files from the list` // fine: UI text, not SQL
}
