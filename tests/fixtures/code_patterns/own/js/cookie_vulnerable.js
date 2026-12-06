// Sample for own-js-cookie (Express, Fastify): the sign-in cookie made readable by scripts or
// sent over plain http.
const express = require("express");
const session = require("express-session");

const app = express();
app.use(
  session({
    secret: process.env.SESSION_SECRET,
    cookie: {
      httpOnly: false, // expect: own-js-cookie
      secure: false, // expect: own-js-cookie
    },
  })
);

app.post("/login", (req, res) => {
  res.cookie("auth_token", makeToken(req.body.user), { httpOnly: false }); // expect: own-js-cookie
  res.end();
});

async function start(server) {
  await server.register(fastifySession, {
    cookieName: "connect.sid",
    cookie: { secure: false }, // expect: own-js-cookie
  });
}
