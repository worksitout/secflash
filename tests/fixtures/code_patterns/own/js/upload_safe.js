// Careful counterpart of upload_vulnerable.js: the ending is checked against a list and the
// stored name is one the app makes.
const crypto = require("crypto");
const path = require("path");
const multer = require("multer");

const ALLOWED = new Set([".png", ".jpg"]);
const storage = multer.diskStorage({
  destination: "uploads",
  filename: (req, file, cb) => cb(null, crypto.randomUUID() + path.extname(file.originalname)),
});
module.exports = multer({
  storage,
  fileFilter: (req, file, cb) => cb(null, ALLOWED.has(path.extname(file.originalname))),
});
