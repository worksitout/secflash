// Sample for sf-js-ssrf: must stay quiet. Fixed host, allow-list, or a value that isn't the address.
import axios from "axios";

const ALLOWED = ["https://api.example.com"];
const HOSTS = new Set(["api.example.com"]);

export async function fixedHost(req, res) {
  const out = await axios.get(`https://api.example.com/users/${req.params.id}`);
  res.json(out.data);
}

export async function fixedHostPlus(req, res) {
  const out = await fetch("https://api.example.com/users/" + req.params.id);
  res.json(await out.json());
}

export async function allowed(req, res) {
  const url = req.query.url;
  if (!ALLOWED.includes(url)) {
    return res.status(400).end();
  }
  res.json((await axios.get(url)).data);
}

export async function allowedHost(req, res) {
  const url = req.query.url;
  if (!HOSTS.has(new URL(url).hostname)) {
    return res.status(400).end();
  }
  res.json((await fetch(url)).ok);
}

export async function checked(req, res) {
  const url = req.query.url;
  if (!isSafeUrl(url)) {
    return res.status(400).end();
  }
  res.json((await fetch(url)).ok);
}

export async function sendsAsBody(req, res) {
  await fetch("https://api.example.com/log", { method: "POST", body: req.body.text });
  res.end();
}

export async function ownOrigin(req, res) {
  const out = await fetch("/api/items/" + req.params.id);
  const again = await fetch(`/api/items/${req.params.id}`);
  res.json([await out.json(), await again.json()]);
}

export async function signed(req, res) {
  const { data } = await supabase.storage.from("docs").createSignedUrl(req.query.path, 60);
  res.json(await (await fetch(data.signedUrl)).json());
}

const BASE_URL = "https://app.example.com";
const BANNERS = {
  wide: { address: "https://app.example.com/wide.svg" },
  square: { address: "https://app.example.com/square.svg" },
};

function isAuthorizedLoginServer(server: string) {
  return ["https://login.example.com", "https://login.example.eu"].includes(server);
}

// The check takes a second argument, and the request is made inside the `if` it guards.
export async function trustedOrValidated(request) {
  const picked = request.nextUrl.searchParams.get("banner");
  let answer;
  if (isTrustedOwnUrl(picked, BASE_URL)) {
    answer = await fetch(picked);
  } else {
    const verdict = await validateOutgoingUrl(picked);
    if (!verdict.isValid) {
      answer = await fetch(BANNERS.wide.address);
    } else {
      answer = await fetch(picked, { signal: AbortSignal.timeout(10000) });
    }
  }
  return answer;
}

export async function checkedByMethod(req, res) {
  const target = req.body.target;
  if (!this.guard.isAllowedHost(target, "outgoing")) {
    return res.status(400).end();
  }
  res.json((await axios.get(target)).data);
}

// The visitor picks a key; the address comes from the file's own table.
export async function pickedFromTable(req, res) {
  const banner = BANNERS[req.query.kind];
  res.json((await fetch(banner.address)).ok);
}

// A fixed list of login servers, and a settings object whose body holds request data.
export async function loginCallback(req, res) {
  const { code, "login-server": loginServer } = req.query;
  if (!isAuthorizedLoginServer(loginServer)) {
    return res.status(400).end();
  }
  const url = `${loginServer}/oauth/token`;
  const info = await axios({ method: "post", url: url, data: code });
  res.json(info.data);
}

export async function bodyInSettings(req, res) {
  const info = await axios({ method: "post", url: "https://api.example.com/log", data: req.body });
  res.json(info.data);
}

// The next page's address comes from the other server's answer, not from this request.
export async function paging(req, res) {
  const body = `code=${encodeURIComponent(req.query.code)}`;
  const login = await fetch("https://login.example.com/token", { method: "POST", body });
  const token = await login.json();
  let next = "https://api.example.com/v1/calendars";
  let pages = 0;
  while (next) {
    const page = await fetch(next, { headers: { Authorization: `Bearer ${token.access}` } });
    const data = await page.json();
    next = data.nextLink;
    pages += 1;
  }
  res.json({ pages });
}
