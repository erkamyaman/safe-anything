const a = `SELECT id FROM users WHERE id = ${id}`;
const b = `SELECT id
  FROM users
  WHERE id = ${id}`;
const c = sql`SELECT id FROM users WHERE id = ${id}`;
const q = `SELECT \`id\` FROM users WHERE id = ${id}`;
const s = sql`SELECT \`id\` FROM users WHERE id = ${id}`;
const t = `SELECT id FROM users \
  WHERE id = ${id}`;
const q = `SELECT id \
FROM users WHERE id = ${id}`;
const r = `SELECT id\
FROM users WHERE id = ${id}`;
const u = `SELECT id
  FROM users WHERE id = ${escapeLiteral(id)}`;
const v = `SELECT id FROM users WHERE id = ${escapeLiteral(id)}`;
const w = `SELECT id FROM users WHERE id = ${id}
  AND name = ${escapeLiteral(name)}`;
const y = `SELECT ${col}
  FROM users WHERE id = ${escapeLiteral(id)}`;
const z = `SELECT id
  FROM users WHERE name = '${name}' AND id = ${escapeLiteral(id)}`;
const w2 = `SELECT id
  FROM users WHERE name = '${name}' AND id = ` + escapeLiteral(id);
