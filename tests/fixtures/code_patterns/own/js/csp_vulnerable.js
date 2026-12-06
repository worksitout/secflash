// Sample for own-js-csp: the policy lets inline scripts run.
const express = require("express");

const app = express();
app.use((req, res, next) => {
  res.setHeader("Content-Security-Policy", "script-src 'self' 'unsafe-inline'"); // expect: own-js-csp
  next();
});
