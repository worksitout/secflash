// Sample for sf-js-path (Express, Next.js pages API): must be caught on the marked lines.
const fs = require("fs");
const path = require("path");
const yaml = require("js-yaml");

function read(req, res) {
  fs.readFile(path.join(__dirname, "files", req.query.name), (err, data) => res.end(data)); // expect: sf-js-path
}

function stream(req, res) {
  fs.createReadStream("uploads/" + req.params.file).pipe(res); // expect: sf-js-path
}

function send(req, res) {
  res.sendFile(req.query.path); // expect: sf-js-path
}

function upload(req, res) {
  fs.writeFileSync("uploads/" + req.file.originalname, req.file.buffer); // expect: sf-js-path
  res.end();
}

function take(req, res) {
  res.download(path.resolve("files", req.body.name)); // expect: sf-js-path
}

async function save(req, res) {
  await fs.promises.writeFile("/tmp/" + req.body.name, req.body.text); // expect: sf-js-path
  res.end();
}

// A YAML load of what's in the file is not request data: only the path is flagged.
function config(req, res) {
  res.json(yaml.load(fs.readFileSync("./data/" + req.body.key + ".yml", "utf8"))); // expect: sf-js-path
}

module.exports = { read, stream, send, upload, take, save, config };
