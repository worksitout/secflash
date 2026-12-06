// Sample for sf-js-sql (Express, mysql and sqlite): must be caught on the marked lines.
const db = require("./db");

function findUser(req, res) {
  db.query("SELECT * FROM users WHERE id = " + req.query.id, (err, rows) => res.json(rows)); // expect: sf-js-sql
}

function search(req, res) {
  const term = req.body.term;
  const sql = `SELECT * FROM items WHERE name LIKE '%${term}%'`;
  return db.all(sql, (err, rows) => res.json(rows)); // expect: sf-js-sql
}

// Crosses a function inside this file (--taint-intrafile).
function byName(name) {
  return db.query("SELECT * FROM users WHERE name = '" + name + "'"); // expect: sf-js-sql
}

function lookup(req, res) {
  byName(req.params.name).then((rows) => res.json(rows));
}

module.exports = { findUser, search, lookup };
