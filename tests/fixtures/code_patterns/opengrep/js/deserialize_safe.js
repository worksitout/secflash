// Sample for sf-js-deserialize: must stay quiet.
const serialize = require("node-serialize");
const yaml = require("js-yaml");
const fs = require("fs");

function profile(req, res) {
  res.json(JSON.parse(req.cookies.profile));
}

function config(req, res) {
  res.json(yaml.load(req.body.config, { schema: yaml.JSON_SCHEMA }));
}

function local(req, res) {
  res.json(yaml.load(fs.readFileSync("config.yml", "utf8")));
}

function fixed(req, res) {
  res.json(serialize.unserialize('{"a":1}'));
}

function namedByRequest(req, res) {
  res.json(yaml.load(fs.readFileSync("configs/" + parseInt(req.query.id, 10) + ".yml", "utf8")));
}

module.exports = { profile, config, local, fixed, namedByRequest };
