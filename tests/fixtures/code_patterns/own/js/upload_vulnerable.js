// Sample for own-js-upload: multer keeps the name the browser sent, in a served folder, with no
// check of the type.
const express = require("express");
const multer = require("multer");

const storage = multer.diskStorage({
  destination: "public/uploads",
  filename: (req, file, cb) => cb(null, file.originalname), // expect: own-js-upload
});
const app = express();
app.post("/avatar", multer({ storage }).single("avatar"), (req, res) => res.end());
