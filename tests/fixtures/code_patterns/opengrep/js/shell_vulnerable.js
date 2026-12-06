// Sample for sf-js-shell (Express): must be caught on the marked lines.
const cp = require("child_process");
const { exec, spawn } = require("node:child_process");

function ping(req, res) {
  exec("ping -c 1 " + req.body.host, (err, out) => res.send("done")); // expect: sf-js-shell
}

function convert(req, res) {
  cp.execSync(`convert ${req.query.file} out.png`); // expect: sf-js-shell
  res.end();
}

function viaShell(req, res) {
  const cmd = "ls " + req.query.dir;
  spawn(cmd, [], { shell: true }); // expect: sf-js-shell
  res.end();
}

module.exports = { ping, convert, viaShell };
