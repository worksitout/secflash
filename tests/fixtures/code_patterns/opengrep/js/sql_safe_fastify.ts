// Sample for sf-js-sql: must stay quiet.
import Fastify from "fastify";
import { pool } from "./db";

const app = Fastify();

app.get("/users", async (request, reply) => {
  const { name } = request.query as UserQuery;
  const out = await pool.query("SELECT * FROM users WHERE name = $1", [name]);
  return out.rows;
});
