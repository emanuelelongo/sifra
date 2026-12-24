import { createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import {
  generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse,
} from "@simplewebauthn/server";

const origin = new URL(process.env.TEST_ORIGIN ?? "https://localhost:8443");
if (origin.protocol !== "https:" || origin.href !== origin.origin + "/") throw new Error("TEST_ORIGIN must be an HTTPS origin.");
const rpID = origin.hostname;
const port = Number(process.env.PORT ?? (origin.port || 443));
const accountLimit = 200;
const sessionLimit = 500;
const sessionLifetime = 30 * 60 * 1000;
const passkeyChallengeLifetime = 5 * 60 * 1000;
const accounts = new Map();
const sessions = new Map();
const codeKey = Buffer.from("12345678901234567890");
const demoName = "demo@example.test";

function createAccount(password) {
  const salt = randomBytes(16);
  return { id: randomBytes(32), salt, passwordHash: scryptSync(password, salt, 32), credentials: new Map() };
}

const demoAccount = createAccount("sifra-test-password");
accounts.set(demoName, demoAccount);

function error(message, status = 400) {
  return Object.assign(new Error(message), { status });
}

function accountName(value) {
  if (typeof value !== "string" || !/^[a-z0-9._+@-]{1,100}$/i.test(value.trim())) {
    throw error("Enter a test username or email.");
  }
  return value.trim().toLowerCase();
}

function session(req, res) {
  const now = Date.now();
  const id = /(?:^|; *)__Host-sifra-test=([a-f0-9]{64})(?:;|$)/.exec(req.headers.cookie ?? "")?.[1];
  const current = sessions.get(id);
  if (current?.expires > now) return current;
  for (const [key, value] of sessions) if (value.expires <= now) sessions.delete(key);
  if (sessions.size >= sessionLimit) throw error("Too many test sessions. Try again later.", 503);
  const next = { expires: now + sessionLifetime };
  const key = randomBytes(32).toString("hex");
  sessions.set(key, next);
  res.setHeader("Set-Cookie", `__Host-sifra-test=${key}; Secure; HttpOnly; SameSite=Strict; Path=/`);
  return next;
}

async function body(req) {
  const maxSize = 65536;
  const length = req.headers["content-length"];
  if (length !== undefined && (Number(length) < 1 || Number(length) > maxSize)) throw error("Invalid request size.", 413);
  if (req.headers["content-type"] !== "application/json") throw error("Expected JSON.", 415);
  const chunks = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > maxSize) {
      req.resume();
      throw error("Invalid request size.", 413);
    }
    chunks.push(chunk);
  }
  try {
    const data = JSON.parse(Buffer.concat(chunks).toString());
    if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error();
    return data;
  } catch {
    throw error("Invalid JSON.");
  }
}

function demoCodeValid(code) {
  if (typeof code !== "string" || !/^\d{6}$/.test(code)) return false;
  const step = BigInt(Math.floor(Date.now() / 30000));
  const counter = Buffer.alloc(8);
  return [-1n, 0n, 1n].some(delta => {
    counter.writeBigUInt64BE(step + delta);
    const digest = createHmac("sha1", codeKey).update(counter).digest();
    const offset = digest[digest.length - 1] & 15;
    const value = (digest.readUInt32BE(offset) & 0x7fffffff) % 1000000;
    return timingSafeEqual(Buffer.from(String(value).padStart(6, "0")), Buffer.from(code));
  });
}

async function api(path, data, current) {
  if (path === "/api/password" || path === "/api/account") {
    const name = accountName(data.username);
    if (typeof data.password !== "string" || !data.password || data.password.length > 256) throw error("Enter a test password.");
    let account = accounts.get(name);
    if (path === "/api/account") {
      if (account) throw error("That test account already exists.", 409);
      if (accounts.size >= accountLimit) throw error("The site has reached its test account limit.", 503);
      account = createAccount(data.password);
      accounts.set(name, account);
    } else if (!account || !timingSafeEqual(scryptSync(data.password, account.salt, 32), account.passwordHash)) {
      throw error("Incorrect test username or password.", 401);
    }
    current.challenge = undefined;
    current.account = data.otp ? undefined : name;
    current.otp = data.otp ? { name, expires: Date.now() + 120000 } : undefined;
    return { signedIn: !current.otp };
  }
  if (path === "/api/otp") {
    if (!current.otp || current.otp.expires <= Date.now()) throw error("Start the OTP sign-in again.", 401);
    if (!demoCodeValid(data.code)) throw error("Incorrect or expired test code.", 401);
    current.account = current.otp.name;
    current.otp = undefined;
    return { signedIn: true };
  }
  if (path === "/api/logout") {
    delete current.account;
    delete current.otp;
    delete current.challenge;
    return {};
  }
  if (path === "/api/passkey/register/options" || path === "/api/passkey/login/options") {
    const register = path.includes("/register/");
    const name = register ? current.account : accountName(data.username);
    const account = accounts.get(name);
    if (register && (!account || name === demoName)) throw error("Sign in to your own test account to add a passkey.", 401);
    if (!register && !account?.credentials.size) throw error("No passkey is registered for this test account.", 404);
    if (register && account.credentials.size >= 8) throw error("This test account already has eight passkeys.");
    const credentials = [...account.credentials.values()].map(({ id }) => ({ id }));
    const options = register
      ? await generateRegistrationOptions({
        rpName: "Sifra Login Test", rpID, userName: name, userID: account.id,
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        supportedAlgorithmIDs: [-7, -257],
        excludeCredentials: credentials,
      })
      : await generateAuthenticationOptions({ rpID, allowCredentials: credentials, userVerification: "required" });
    const expires = Date.now() + passkeyChallengeLifetime;
    current.challenge = { value: options.challenge, name, register, expires };
    current.expires = Math.max(current.expires, expires);
    return options;
  }
  if (path === "/api/passkey/register/verify" || path === "/api/passkey/login/verify") {
    const register = path.includes("/register/");
    const challenge = current.challenge;
    delete current.challenge;
    if (!challenge || challenge.register !== register || challenge.expires <= Date.now()
      || (register && challenge.name !== current.account)) throw error("Start the passkey request again.", 401);
    const account = accounts.get(challenge.name);
    const expected = { response: data, expectedChallenge: challenge.value, expectedOrigin: origin.origin, expectedRPID: rpID };
    if (register) {
      const result = await verifyRegistrationResponse(expected).catch(() => null);
      if (!result?.verified) throw error("Passkey registration could not be verified.", 401);
      if (accounts.get(challenge.name) !== account) throw error("The test account was reset. Create it again.", 409);
      const credential = result.registrationInfo.credential;
      if (account.credentials.size >= 8 || account.credentials.has(credential.id)) throw error("This passkey cannot be added.", 409);
      account.credentials.set(credential.id, credential);
      return { registered: true };
    }
    const credential = account.credentials.get(data.id);
    if (!credential) throw error("Passkey does not belong to this test account.", 401);
    const result = await verifyAuthenticationResponse({ ...expected, credential }).catch(() => null);
    if (!result?.verified) throw error("Passkey sign-in could not be verified.", 401);
    if (accounts.get(challenge.name) !== account) throw error("The test account was reset. Create it again.", 409);
    credential.counter = Math.max(credential.counter, result.authenticationInfo.newCounter);
    current.account = challenge.name;
    delete current.otp;
    return { signedIn: true };
  }
  throw error("Unknown endpoint.", 404);
}

const assets = new Map();
for (const [path, name, type] of [
  ["/", "index.html", "text/html"],
  ["/style.css", "style.css", "text/css"],
  ["/app.js", "app.js", "text/javascript"],
  ["/webauthn.js", "node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js", "text/javascript"],
]) {
  const data = await readFile(new URL(name, import.meta.url));
  assets.set(path, { data, type });
}

async function handle(req, res) {
  res.setHeader("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Cache-Control", "no-store");
  try {
    const path = (req.url ?? "").split("?")[0];
    if (req.method === "GET" && path === "/healthz") return res.end("ok");
    if (req.method === "GET" && assets.has(path)) {
      const { data, type } = assets.get(path);
      res.setHeader("Content-Type", type + "; charset=utf-8");
      return res.end(data);
    }
    if (req.method !== "POST" || !path.startsWith("/api/")) throw error("Not found.", 404);
    if (req.headers.origin !== origin.origin) throw error("Unexpected request origin.", 403);
    const data = await body(req);
    res.setHeader("Content-Type", "application/json");
    if (path === "/api/reset") {
      accounts.clear();
      accounts.set(demoName, demoAccount);
      sessions.clear();
      res.setHeader("Set-Cookie", "__Host-sifra-test=; Max-Age=0; Secure; HttpOnly; SameSite=Strict; Path=/");
      return res.end("{}");
    }
    const current = session(req, res);
    res.end(JSON.stringify(await api(path, data, current)));
  } catch (failure) {
    res.statusCode = failure.status ?? 500;
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ error: failure.status ? failure.message : "The test server could not complete the request." }));
  }
}

const server = process.env.TLS_CERT && process.env.TLS_KEY
  ? createHttpsServer({ cert: await readFile(process.env.TLS_CERT), key: await readFile(process.env.TLS_KEY) }, handle)
  : createServer(handle);
server.listen(port, process.env.LISTEN_HOST ?? "127.0.0.1", () => console.log(`Sifra login test: ${origin.origin}`));
