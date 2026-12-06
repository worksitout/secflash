// Sample for sf-js-ssrf (Express, Fastify): must be caught on the marked lines.
const axios = require("axios");
const http = require("http");

async function preview(req, res) {
  const out = await axios.get(req.query.url); // expect: sf-js-ssrf
  res.json({ size: out.data.length });
}

async function hook(req, res) {
  const target = req.body.webhook;
  await fetch(target, { method: "POST" }); // expect: sf-js-ssrf
  res.end();
}

function raw(req, res) {
  http.get("http://" + req.query.host + "/status", (r) => res.end()); // expect: sf-js-ssrf
}

function fastifyRoute(app) {
  app.get("/proxy", async (request, reply) => {
    return got(request.query.url); // expect: sf-js-ssrf
  });
}

// A settings object: its address is what counts.
async function settings(req, res) {
  const { "login-server": loginServer } = req.query;
  const info = await axios({ method: "post", url: `${loginServer}/oauth/token` }); // expect: sf-js-ssrf
  res.json(info.data);
}

// A name that sounds like a check but isn't about the address.
async function wrongCheck(req, res) {
  const target = req.body.target;
  if (!isValidJson(target)) {
    return res.status(400).end();
  }
  res.json((await axios.get(target)).data); // expect: sf-js-ssrf
}

// The first request already goes where the visitor says; so does one after its answer was read.
async function firstHop(req, res) {
  const out = await fetch(req.query.start, { method: "POST" }); // expect: sf-js-ssrf
  const data = await out.json();
  await fetch(req.query.then + data.path); // expect: sf-js-ssrf
  res.end();
}

module.exports = { preview, hook, raw, fastifyRoute, settings, wrongCheck, firstHop };
