"use strict";

const http = require("node:http");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");
const fs = require("node:fs");
const path = require("node:path");

const PORT = process.env.PORT || 3000;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "https://ccna.estmain.net";
const SESSION_SECRET = process.env.SESSION_SECRET;
const DB_PATH = process.env.DB_PATH || "/app/data/app.db";
const TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const MAX_STATE_BYTES = 2 * 1024 * 1024; // generous cap, real state JSON is a few KB
const MAX_BODY_BYTES = 3 * 1024 * 1024;

if (!SESSION_SECRET) {
  console.error("FATAL: SESSION_SECRET env var is not set.");
  process.exit(1);
}

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    state_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );
`);

/* ---------- migration: add optional leaderboard-display-name columns ----------
   username: user-chosen, shown on the leaderboard if set.
   random_name: auto-generated once at registration, used as the anonymous
   fallback so the leaderboard never has to expose the email. Both are
   ALTER TABLE'd in behind an existence check so this is safe to run against
   an already-populated production DB. */
const usersCols = db.prepare("PRAGMA table_info(users)").all().map((c) => c.name);
if (!usersCols.includes("username")) db.exec("ALTER TABLE users ADD COLUMN username TEXT");
if (!usersCols.includes("random_name")) db.exec("ALTER TABLE users ADD COLUMN random_name TEXT");

const NAME_ADJ = ["Swift", "Quiet", "Bright", "Rapid", "Steady", "Clever", "Bold", "Sharp", "Calm", "Eager", "Nimble", "Brave", "Cool", "Wise", "Fast"];
const NAME_NOUN = ["Packet", "Router", "Switch", "Subnet", "Gateway", "Uplink", "Node", "Frame", "Socket", "Firewall", "Bridge", "Segment", "Relay", "Cable", "Ping"];
function generateRandomName() {
  const a = NAME_ADJ[crypto.randomInt(NAME_ADJ.length)];
  const n = NAME_NOUN[crypto.randomInt(NAME_NOUN.length)];
  const num = crypto.randomInt(100, 1000);
  return a + " " + n + " " + num;
}

// backfill any pre-existing accounts (created before this migration) with a random_name
const usersMissingName = db.prepare("SELECT id FROM users WHERE random_name IS NULL").all();
if (usersMissingName.length > 0) {
  const stmtBackfillName = db.prepare("UPDATE users SET random_name = ? WHERE id = ?");
  usersMissingName.forEach((u) => stmtBackfillName.run(generateRandomName(), u.id));
}

/* ---------- password hashing (scrypt, built-in, no deps) ---------- */
function hashPassword(password, saltHex) {
  const salt = saltHex ? Buffer.from(saltHex, "hex") : crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return { hash: hash.toString("hex"), salt: salt.toString("hex") };
}

function verifyPassword(password, hashHex, saltHex) {
  const salt = Buffer.from(saltHex, "hex");
  const candidate = crypto.scryptSync(password, salt, 64);
  const stored = Buffer.from(hashHex, "hex");
  if (candidate.length !== stored.length) return false;
  return crypto.timingSafeEqual(candidate, stored);
}

/* ---------- stateless signed session tokens (HMAC-SHA256) ---------- */
function base64url(buf) {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function base64urlDecode(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  return Buffer.from(str, "base64");
}
function signToken(payload) {
  const body = base64url(JSON.stringify(payload));
  const sig = base64url(crypto.createHmac("sha256", SESSION_SECRET).update(body).digest());
  return body + "." + sig;
}
function verifyToken(token) {
  if (typeof token !== "string" || token.indexOf(".") === -1) return null;
  const [body, sig] = token.split(".");
  const expectedSig = base64url(crypto.createHmac("sha256", SESSION_SECRET).update(body).digest());
  const a = Buffer.from(sig || "");
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let payload;
  try { payload = JSON.parse(base64urlDecode(body).toString("utf8")); } catch (e) { return null; }
  if (!payload || typeof payload.uid !== "number" || typeof payload.exp !== "number") return null;
  if (Date.now() > payload.exp) return null;
  return payload;
}

/* ---------- very small in-memory login throttle (per email) ---------- */
const loginAttempts = new Map(); // email -> { count, resetAt }
const MAX_ATTEMPTS = 10;
const ATTEMPT_WINDOW_MS = 15 * 60 * 1000;

function isThrottled(email) {
  const rec = loginAttempts.get(email);
  if (!rec) return false;
  if (Date.now() > rec.resetAt) { loginAttempts.delete(email); return false; }
  return rec.count >= MAX_ATTEMPTS;
}
function recordFailedAttempt(email) {
  const rec = loginAttempts.get(email);
  if (!rec || Date.now() > rec.resetAt) {
    loginAttempts.set(email, { count: 1, resetAt: Date.now() + ATTEMPT_WINDOW_MS });
  } else {
    rec.count += 1;
  }
}
function clearAttempts(email) {
  loginAttempts.delete(email);
}

/* ---------- validation helpers ---------- */
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
function normalizeEmail(email) {
  return typeof email === "string" ? email.trim().toLowerCase() : "";
}
function isValidEmail(email) {
  return EMAIL_RE.test(email) && email.length <= 254;
}
function isValidPassword(pw) {
  return typeof pw === "string" && pw.length >= 8 && pw.length <= 200;
}
const USERNAME_RE = /^[\p{L}\p{N} _.-]+$/u;
function isValidUsername(trimmed) {
  if (trimmed.length === 0) return true; // empty is allowed -- clears back to the random name
  return trimmed.length >= 3 && trimmed.length <= 24 && USERNAME_RE.test(trimmed);
}

/* ---------- db helpers ---------- */
const stmtGetUserByEmail = db.prepare("SELECT * FROM users WHERE email = ?");
const stmtGetUserById = db.prepare("SELECT * FROM users WHERE id = ?");
const stmtInsertUser = db.prepare(
  "INSERT INTO users (email, password_hash, password_salt, state_json, random_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
);
const stmtUpdateState = db.prepare("UPDATE users SET state_json = ?, updated_at = ? WHERE id = ?");
const stmtUpdatePassword = db.prepare("UPDATE users SET password_hash = ?, password_salt = ?, updated_at = ? WHERE id = ?");
const stmtUpdateUsername = db.prepare("UPDATE users SET username = ?, updated_at = ? WHERE id = ?");
const stmtAllUsersForLeaderboard = db.prepare("SELECT id, username, random_name, state_json FROM users");

/* ---------- HTTP plumbing ---------- */
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Payload too large"), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch (e) {
        reject(Object.assign(new Error("Invalid JSON body"), { statusCode: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, statusCode, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
    "Access-Control-Allow-Credentials": "false",
    "Vary": "Origin"
  });
  res.end(body);
}

function getBearerToken(req) {
  const h = req.headers["authorization"];
  if (!h || !h.startsWith("Bearer ")) return null;
  return h.slice(7).trim();
}

function requireAuth(req, res) {
  const token = getBearerToken(req);
  const payload = token ? verifyToken(token) : null;
  if (!payload) {
    sendJson(res, 401, { error: "Unauthorized" });
    return null;
  }
  const user = stmtGetUserById.get(payload.uid);
  if (!user) {
    sendJson(res, 401, { error: "Unauthorized" });
    return null;
  }
  return user;
}

function userPublic(user) {
  return { email: user.email, state: JSON.parse(user.state_json) };
}

const server = http.createServer(async (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", ALLOWED_ORIGIN);
  res.setHeader("Vary", "Origin");

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
      "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Max-Age": "86400"
    });
    return res.end();
  }

  const url = new URL(req.url, "http://internal");
  const p = url.pathname;

  try {
    if (p === "/api/health" && req.method === "GET") {
      return sendJson(res, 200, { ok: true });
    }

    if (p === "/api/register" && req.method === "POST") {
      const body = await readJsonBody(req);
      const email = normalizeEmail(body.email);
      const password = body.password;
      if (!isValidEmail(email)) return sendJson(res, 400, { error: "Please enter a valid email address." });
      if (!isValidPassword(password)) return sendJson(res, 400, { error: "Password must be at least 8 characters." });
      if (stmtGetUserByEmail.get(email)) return sendJson(res, 409, { error: "An account with this email already exists." });

      const { hash, salt } = hashPassword(password);
      const now = Date.now();
      const initialState = body.state && typeof body.state === "object" ? body.state : {};
      if (Buffer.byteLength(JSON.stringify(initialState)) > MAX_STATE_BYTES) {
        return sendJson(res, 400, { error: "Progress data too large." });
      }
      const randomName = generateRandomName();
      const info = stmtInsertUser.run(email, hash, salt, JSON.stringify(initialState), randomName, now, now);
      const token = signToken({ uid: Number(info.lastInsertRowid), exp: Date.now() + TOKEN_TTL_MS });
      return sendJson(res, 201, { token: token, email: email, state: initialState, username: null, randomName: randomName });
    }

    if (p === "/api/login" && req.method === "POST") {
      const body = await readJsonBody(req);
      const email = normalizeEmail(body.email);
      const password = body.password;
      if (!isValidEmail(email) || typeof password !== "string") {
        return sendJson(res, 400, { error: "Please enter your email and password." });
      }
      if (isThrottled(email)) {
        return sendJson(res, 429, { error: "Too many failed attempts. Try again in a few minutes." });
      }
      const user = stmtGetUserByEmail.get(email);
      if (!user || !verifyPassword(password, user.password_hash, user.password_salt)) {
        recordFailedAttempt(email);
        return sendJson(res, 401, { error: "Incorrect email or password." });
      }
      clearAttempts(email);
      const token = signToken({ uid: user.id, exp: Date.now() + TOKEN_TTL_MS });
      return sendJson(res, 200, { token: token, email: user.email, state: JSON.parse(user.state_json), username: user.username || null, randomName: user.random_name });
    }

    if (p === "/api/state" && req.method === "GET") {
      const user = requireAuth(req, res);
      if (!user) return;
      return sendJson(res, 200, { state: JSON.parse(user.state_json) });
    }

    if (p === "/api/state" && req.method === "PUT") {
      const user = requireAuth(req, res);
      if (!user) return;
      const body = await readJsonBody(req);
      if (!body.state || typeof body.state !== "object" || Array.isArray(body.state)) {
        return sendJson(res, 400, { error: "Missing or invalid state." });
      }
      const stateJson = JSON.stringify(body.state);
      if (Buffer.byteLength(stateJson) > MAX_STATE_BYTES) {
        return sendJson(res, 400, { error: "Progress data too large." });
      }
      stmtUpdateState.run(stateJson, Date.now(), user.id);
      return sendJson(res, 200, { ok: true });
    }

    if (p === "/api/change-password" && req.method === "POST") {
      const user = requireAuth(req, res);
      if (!user) return;
      const body = await readJsonBody(req);
      if (typeof body.oldPassword !== "string" || !verifyPassword(body.oldPassword, user.password_hash, user.password_salt)) {
        return sendJson(res, 401, { error: "Current password is incorrect." });
      }
      if (!isValidPassword(body.newPassword)) {
        return sendJson(res, 400, { error: "New password must be at least 8 characters." });
      }
      const { hash, salt } = hashPassword(body.newPassword);
      stmtUpdatePassword.run(hash, salt, Date.now(), user.id);
      return sendJson(res, 200, { ok: true });
    }

    if (p === "/api/username" && req.method === "PUT") {
      const user = requireAuth(req, res);
      if (!user) return;
      const body = await readJsonBody(req);
      const trimmed = typeof body.username === "string" ? body.username.trim() : "";
      if (!isValidUsername(trimmed)) {
        return sendJson(res, 400, { error: "Name must be 3-24 characters (letters, numbers, spaces, - and . allowed), or empty to go back to an anonymous name." });
      }
      const toStore = trimmed.length === 0 ? null : trimmed;
      stmtUpdateUsername.run(toStore, Date.now(), user.id);
      return sendJson(res, 200, { username: toStore, displayName: toStore || user.random_name });
    }

    if (p === "/api/leaderboard" && req.method === "GET") {
      const token = getBearerToken(req);
      const payload = token ? verifyToken(token) : null;
      const requesterId = payload ? payload.uid : null;
      const rows = stmtAllUsersForLeaderboard.all();
      const entries = rows.map((r) => {
        let xp = 0, correct = 0;
        try {
          const s = JSON.parse(r.state_json);
          xp = s.xp || 0;
          correct = s.lifetimeCorrect || 0;
        } catch (e) { /* leave xp/correct at 0 */ }
        if (typeof xp !== "number" || !isFinite(xp)) xp = 0;
        if (typeof correct !== "number" || !isFinite(correct)) correct = 0;
        return { id: r.id, displayName: r.username || r.random_name || "Anonymous", xp: xp, correct: correct };
      });
      entries.sort((a, b) => b.xp - a.xp);
      const leaderboard = entries.map((e, i) => ({
        rank: i + 1,
        displayName: e.displayName,
        xp: e.xp,
        level: Math.floor(e.xp / 100) + 1,
        correct: e.correct,
        isYou: requesterId !== null && e.id === requesterId
      }));
      return sendJson(res, 200, { leaderboard: leaderboard });
    }

    return sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    const statusCode = err && err.statusCode ? err.statusCode : 500;
    if (statusCode === 500) console.error(err);
    return sendJson(res, statusCode, { error: statusCode === 500 ? "Internal server error" : err.message });
  }
});

server.listen(PORT, () => {
  console.log("ccna-trainer-api listening on :" + PORT);
});
