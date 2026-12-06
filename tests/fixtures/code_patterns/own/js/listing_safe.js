// Careful counterpart of listing_vulnerable.js: the files are served, the folders are not listed.
import express from "express";
import fastifyStatic from "@fastify/static";

const app = express();
app.use("/downloads", express.static("downloads", { index: false }));

export async function vendor(server) {
  await server.register(fastifyStatic, { root: "client/vendor", list: false });
}
