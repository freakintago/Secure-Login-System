require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const sqlite3 = require("sqlite3").verbose();
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";
const SESSION_SECRET = process.env.SESSION_SECRET;

if (isProduction && (!SESSION_SECRET || SESSION_SECRET.length < 32)) {
  throw new Error("Set SESSION_SECRET to a random value of at least 32 characters.");
}

const db = new sqlite3.Database(process.env.DB_PATH || path.join(__dirname, "users.db"));
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
});

app.disable("x-powered-by");
if (isProduction) app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: {
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    styleSrc: ["'self'"],
    imgSrc: ["'self'", "data:"],
    connectSrc: ["'self'"],
    objectSrc: ["'none'"],
    frameAncestors: ["'none'"]
  }
}}));
app.use(express.json({ limit: "10kb" }));
app.use(express.urlencoded({ extended: false, limit: "10kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: __dirname }),
  secret: SESSION_SECRET || "development-only-change-this-secret",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: isProduction,
    sameSite: "strict",
    maxAge: 1000 * 60 * 60
  }
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many attempts. Please wait 15 minutes and try again." }
});
app.use(express.static(path.join(__dirname, "public")));

function validUsername(value) {
  return typeof value === "string" && /^[a-zA-Z0-9_]{3,24}$/.test(value);
}
function validPassword(value) {
  return typeof value === "string" && value.length >= 10 && value.length <= 72;
}
function requireAuth(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: "Please sign in first." });
  next();
}

app.post("/api/register", authLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  if (!validUsername(username)) return res.status(400).json({ error: "Username must be 3–24 letters, numbers, or underscores." });
  if (!validPassword(password)) return res.status(400).json({ error: "Password must be 10–72 characters." });

  try {
    const hash = await bcrypt.hash(password, 12);
    db.run("INSERT INTO users (username, password_hash) VALUES (?, ?)", [username, hash], function (err) {
      if (err) return res.status(409).json({ error: "That username may already be taken." });
      req.session.regenerate((sessionErr) => {
        if (sessionErr) return res.status(500).json({ error: "Could not start your session." });
        req.session.user = { id: this.lastID, username };
        res.status(201).json({ message: "Account created. You are signed in.", username });
      });
    });
  } catch {
    res.status(500).json({ error: "Registration failed. Please try again." });
  }
});

app.post("/api/login", authLimiter, (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "Enter your username and password." });
  }
  db.get("SELECT id, username, password_hash FROM users WHERE username = ?", [username], async (err, user) => {
    if (err) return res.status(500).json({ error: "Sign-in is temporarily unavailable." });
    const matches = user ? await bcrypt.compare(password, user.password_hash) : false;
    if (!matches) return res.status(401).json({ error: "Incorrect username or password." });
    req.session.regenerate((sessionErr) => {
      if (sessionErr) return res.status(500).json({ error: "Could not start your session." });
      req.session.user = { id: user.id, username: user.username };
      res.json({ message: "Signed in successfully.", username: user.username });
    });
  });
});

app.get("/api/me", requireAuth, (req, res) => res.json({ username: req.session.user.username }));
app.post("/api/logout", requireAuth, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid", { httpOnly: true, sameSite: "strict", secure: isProduction });
    res.json({ message: "You have been signed out." });
  });
});
app.get("/healthz", (_req, res) => res.json({ status: "ok" }));
app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.listen(PORT, () => console.log(`Secure Login System running on port ${PORT}`));