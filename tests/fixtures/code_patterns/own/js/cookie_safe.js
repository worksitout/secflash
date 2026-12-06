// Careful counterpart of cookie_vulnerable.js: the sign-in cookie keeps both marks; a cookie that
// holds no sign-in (a theme, the CSRF token the page reads) may go without.
const express = require("express");
const session = require("express-session");

const app = express();
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { httpOnly: true, secure: true } }));

app.get("/theme", (req, res) => {
  res.cookie("theme", "dark", { httpOnly: false });
  res.cookie("XSRF-TOKEN", req.csrfToken(), { httpOnly: false });
  res.json({ secure: false });
});
