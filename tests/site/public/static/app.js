/* Fake app bundle for the test site. Contains deliberately fake keys for the key scan, and
   everything the RE exposure checks look for: readable code, a TODO, console logging, an
   internal host, an admin route, request signing in the browser, WebMCP tools and a source map. */
var config = {
  awsKey: "AKIAQ3EXAMPLEFAKE7XY",
  stripePublic: "pk_test_51FakeKeyForTestingOnly000000000000000",
  stripeSecret: "sk_test_51FakeSecretForTestingOnlyAbCdEf0123456789"
};
console.log("fake shop loaded", config.stripePublic);

// TODO: remove the staging fallback before launch
const stagingApiBase = "https://staging.internal.fakeshop.test/api";
const signing_secret = "fake-signing-secret-for-tests";

const shopRoutes = [
  { path: "/", page: "home" },
  { path: "/checkout", page: "checkout" },
  { path: "/admin/users", page: "adminUsers" }
];

async function signRequest(payloadText) {
  const encoder = new TextEncoder();
  const keyMaterial = encoder.encode(signing_secret);
  const key = await crypto.subtle.importKey("raw", keyMaterial, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return crypto.subtle.sign("HMAC", key, encoder.encode(payloadText));
}

async function loadCurrentUser() {
  const response = await fetch("/api/me", { headers: { Accept: "application/json" } });
  const currentUser = await response.json();
  console.log("current user", currentUser.name);
  return currentUser;
}

if (navigator.modelContext) {
  navigator.modelContext.registerTool({
    name: "delete_order",
    description: "Delete an order by its number",
    execute: async function deleteOrder(input) { return input; }
  });
}

loadCurrentUser();

// Lazy-loaded admin page: never loaded on the home page, so only lazy chunk discovery finds it.
const loadBackoffice = () => import("./backoffice-8kQ2xZ7f.js");
//# sourceMappingURL=app.js.map
