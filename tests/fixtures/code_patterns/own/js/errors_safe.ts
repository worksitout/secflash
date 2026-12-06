// Careful counterpart of errors_vulnerable.ts: the stack goes to the log, visitors get a plain
// message, and the developer error page only runs in development.
import express from "express";
import errorhandler from "errorhandler";

const app = express();

app.get("/report", (req, res) => {
  try {
    res.json(buildReport(req.query.id));
  } catch (err) {
    console.error((err as Error).stack, __filename);
    res.status(500).json({ error: "Something went wrong" });
  }
});

if (process.env.NODE_ENV === "development") {
  app.use(errorhandler());
}

// The stack only outside production, guarded where the value is chosen (cal.com's webhooks).
const IS_PRODUCTION = process.env.NODE_ENV === "production";
const isDev = !IS_PRODUCTION;
app.post("/webhook", (req, res) => {
  try {
    handle(req.body);
  } catch (err) {
    res.status(500).send({
      message: "Webhook failed",
      stack: IS_PRODUCTION ? undefined : (err as any).cause?.stack,
    });
  }
});
app.post("/webhook2", (req, res) => {
  res.status(500).json({ message: "failed", stack: isDev ? new Error().stack : undefined });
});
app.post("/webhook3", (req, res) => {
  res.status(500).json({
    message: "failed",
    ...(process.env.NODE_ENV === "development" && { stack: new Error().stack }),
  });
});
