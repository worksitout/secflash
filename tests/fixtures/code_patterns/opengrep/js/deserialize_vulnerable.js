// Sample for sf-js-deserialize: must be caught on the marked lines.
const serialize = require("node-serialize");
const yaml = require("js-yaml");

function profile(req, res) {
  const obj = serialize.unserialize(req.cookies.profile); // expect: sf-js-deserialize
  res.json(obj);
}

function config(req, res) {
  res.json(yaml.load(req.body.config)); // expect: sf-js-deserialize
}

module.exports = { profile, config };
