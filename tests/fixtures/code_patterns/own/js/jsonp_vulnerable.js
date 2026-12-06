// Sample for own-js-jsonp: the signed-in visitor's data sent as JSONP, readable from any site.
const express = require("express");

const app = express();
app.get("/me", (req, res) => {
  res.jsonp({ email: req.user.email }); // expect: own-js-jsonp
});
