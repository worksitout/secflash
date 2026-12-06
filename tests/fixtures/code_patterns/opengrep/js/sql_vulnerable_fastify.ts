// Sample for sf-js-sql (Fastify, pg): must be caught on the marked lines.
import Fastify from "fastify";
import { pool } from "./db";

const app = Fastify();

app.get("/users", async (request, reply) => {
  const { name } = request.query as UserQuery;
  const out = await pool.query(`SELECT * FROM users WHERE name = '${name}'`); // expect: sf-js-sql
  return out.rows;
});
