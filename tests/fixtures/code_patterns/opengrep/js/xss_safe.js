// Sample for sf-js-xss: must stay quiet. Escaped, or JSON, or a rendered template.
const escapeHtml = require("escape-html");
const User = require("./user");

function hello(req, res) {
  res.send("<h1>Hello " + escapeHtml(req.query.name) + "</h1>");
}

function asJson(req, res) {
  res.json({ name: req.query.name });
}

function rendered(req, res) {
  res.render("hello", { name: req.query.name });
}

async function loaded(req, res) {
  const user = await User.findById(req.params.id);
  res.send(user);
}

function fastifyRoute(app) {
  app.get("/hi", async (request, reply) => {
    reply.send("Hello " + request.query.name);
  });
}

module.exports = { hello, asJson, rendered, loaded, fastifyRoute };
