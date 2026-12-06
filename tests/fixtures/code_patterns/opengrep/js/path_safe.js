// Sample for sf-js-path: must stay quiet.
const fs = require("fs");
const path = require("path");

const ROOT = path.resolve("files");

function read(req, res) {
  const name = path.basename(req.query.name);
  fs.readFile(path.join(ROOT, name), (err, data) => res.end(data));
}

function checked(req, res) {
  const full = path.resolve(ROOT, req.query.name);
  if (!full.startsWith(ROOT + path.sep)) {
    return res.status(400).end();
  }
  fs.createReadStream(full).pipe(res);
}

function rooted(req, res) {
  res.sendFile(req.params.name, { root: ROOT });
}

function noSlash(req, res) {
  const file = req.params.file;
  if (file.includes("/")) {
    return res.status(403).end();
  }
  res.sendFile(path.resolve("files/", file));
}

function logsRequest(req, res) {
  fs.appendFile("access.log", req.query.name + "\n", () => res.end());
}

module.exports = { read, checked, rooted, noSlash, logsRequest };
