// Sample for own-js-listing: the folders' file lists are shown to visitors.
import express from "express";
import serveIndex from "serve-index";
import fastifyStatic from "@fastify/static";

const app = express();
app.use("/ftp", serveIndex("ftp", { icons: true })); // expect: own-js-listing
app.use("/ftp", express.static("ftp"));

export async function vendor(server) {
  await server.register(fastifyStatic, {
    root: "client/vendor",
    list: { format: "html" }, // expect: own-js-listing
  });
}
