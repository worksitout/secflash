// Sample for own-js-errors: error details shown to every visitor.
import express from "express";
import errorhandler from "errorhandler";
import { InternalServerErrorException } from "@nestjs/common";

const app = express();

app.get("/report", (req, res) => {
  try {
    res.json(buildReport(req.query.id));
  } catch (err) {
    res.status(500).json({ error: err.stack }); // expect: own-js-errors
  }
});

export function fail(err: Error): never {
  throw new InternalServerErrorException({
    error: err.message,
    location: __filename, // expect: own-js-errors
  });
}

app.use(errorhandler()); // expect: own-js-errors

// The guard turned round: production gets the stack.
const IS_PRODUCTION = process.env.NODE_ENV === "production";
app.post("/webhook", (req, res) => {
  res.status(500).send({ stack: IS_PRODUCTION ? new Error().stack : undefined }); // expect: own-js-errors
});
