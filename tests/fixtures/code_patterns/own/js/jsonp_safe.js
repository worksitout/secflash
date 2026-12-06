// Careful counterpart of jsonp_vulnerable.js: plain JSON, which other sites cannot read.
const express = require("express");

const app = express();
app.get("/me", (req, res) => {
  res.json({ email: req.user.email });
});
