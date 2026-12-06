"use client";
// Sample for sf-js-ssrf: must stay quiet. A browser file cannot do SSRF.
export async function load(req) {
  return fetch(req.query.url);
}
