// Sample for the shared sources: must stay quiet. request.get() is the HTTP client, not a header.
const request = require("superagent");
const db = require("./db");

async function load() {
  const out = await request.get("https://api.example.com/config");
  return db.query("SELECT * FROM t WHERE a = " + out.body.a);
}

module.exports = { load };
