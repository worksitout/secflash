// Careful counterpart of csp_vulnerable.js: a new nonce for every answer, so inline scripts run
// only when the server wrote them.
const crypto = require("crypto");
const express = require("express");

const app = express();
app.use((req, res, next) => {
  res.locals.nonce = crypto.randomBytes(16).toString("base64");
  res.setHeader("Content-Security-Policy", `script-src 'self' 'nonce-${res.locals.nonce}'`);
  res.setHeader("X-Note", "style-src 'self' 'unsafe-inline'");
  next();
});
