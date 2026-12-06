// Sample for sf-js-shell: must stay quiet. No shell, or a number, or a fixed command.
const { exec, execFile, spawn } = require("child_process");

function ping(req, res) {
  execFile("ping", ["-c", "1", req.body.host], (err, out) => res.send("done"));
}

function listDir(req, res) {
  spawn("ls", [req.query.dir]);
  res.end();
}

function wait(req, res) {
  const seconds = parseInt(req.query.seconds, 10);
  exec("sleep " + seconds);
  res.end();
}

function uptime(req, res) {
  exec("uptime", (err, out) => res.send("done"));
}

function regexExec(req, res) {
  const found = /^a/.exec(req.query.q);
  res.json(found);
}

module.exports = { ping, listDir, wait, uptime, regexExec };
