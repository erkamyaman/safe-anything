const a = `SELECT id FROM users WHERE id = ${id}`;
const b = `SELECT id
  FROM users
  WHERE id = ${id}`;
const c = sql`SELECT id FROM users WHERE id = ${id}`;
const q = `SELECT \`id\` FROM users WHERE id = ${id}`;
const s = sql`SELECT \`id\` FROM users WHERE id = ${id}`;
const t = `SELECT id FROM users \
  WHERE id = ${id}`;
