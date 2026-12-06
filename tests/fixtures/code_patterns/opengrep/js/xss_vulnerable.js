// Sample for sf-js-xss (Express, Fastify): must be caught on the marked lines.
function hello(req, res) {
  res.send("<h1>Hello " + req.query.name + "</h1>"); // expect: sf-js-xss
}

function page(req, res) {
  const html = `<p>${req.body.comment}</p>`;
  res.status(200).send(html); // expect: sf-js-xss
}

function writes(req, res) {
  res.write(req.params.text); // expect: sf-js-xss
  res.end();
}

function template(name) {
  return "<b>" + name + "</b>";
}

function viaHelper(req, res) {
  res.send(template(req.query.name)); // expect: sf-js-xss
}

function fastifyRoute(app) {
  app.get("/hi", async (request, reply) => {
    reply.type("text/html").send("<p>" + request.query.name + "</p>"); // expect: sf-js-xss
  });
}

module.exports = { hello, page, writes, viaHelper, fastifyRoute };
