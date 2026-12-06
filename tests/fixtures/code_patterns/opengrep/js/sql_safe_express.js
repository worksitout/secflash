// Sample for sf-js-sql: must stay quiet. Values travel as parameters or as numbers.
const db = require("./db");
const counts = new Map();

function findUser(req, res) {
  db.query("SELECT * FROM users WHERE id = ?", [req.query.id], (err, rows) => res.json(rows));
}

function byPage(req, res) {
  const page = parseInt(req.query.page, 10);
  db.query("SELECT * FROM items LIMIT 20 OFFSET " + page, (err, rows) => res.json(rows));
}

function fixedText(req, res) {
  db.all("SELECT * FROM items", (err, rows) => res.json(rows));
}

function notADatabase(req, res) {
  res.json(counts.get(req.query.id));
}

module.exports = { findUser, byPage, fixedText, notADatabase };
