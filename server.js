
import express from "express";
import crypto from "node:crypto";
import pg from "pg";

const app = express();
const PORT = process.env.PORT || 3000;
const { Pool } = pg;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: {
    rejectUnauthorized: false
  }
});

const APP_ID = "359E8y7qteICMmnb8xZly";
const REDIRECT_URI =
  "https://deriv-trading-bot-2cyc.onrender.com/auth/callback";

const pendingLogins = new Map();
let accessToken = null;
let tokenExpiresAt = null;

app.get("/", (req, res) => {
  res.sendFile(new URL("./dashboard.html", import.meta.url).pathname);
});

app.get("/manifest.json", (req, res) => {
  res.sendFile(new URL("./manifest.json", import.meta.url).pathname);
});

app.get("/sw.js", (req, res) => {
  res.sendFile(new URL("./sw.js", import.meta.url).pathname);
});

app.get("/icons/redeen-app-icon-192.png", (req, res) => {
  res.sendFile(new URL("./icons/redeen-app-icon-192.png", import.meta.url).pathname);
});
app.get("/icons/redeen-app-icon-512.png", (req, res) => {
  res.sendFile(new URL("./icons/redeen-app-icon-512.png", import.meta.url).pathname);
});
app.get("/login", (req, res) => {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto
    .createHash("sha256")
    .update(verifier)
    .digest("base64url");

  const state = crypto.randomBytes(24).toString("hex");
  pendingLogins.set(state, {
    verifier,
    createdAt: Date.now()
  });

  const params = new URLSearchParams({
    response_type: "code",
    client_id: APP_ID,
    redirect_uri: REDIRECT_URI,
    scope: "trade",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256"
  });

  res.redirect(
    `https://auth.deriv.com/oauth2/auth?${params.toString()}`
  );
});

app.get("/auth/callback", async (req, res) => {
  const { code, state, error } = req.query;

  if (error) {
    return res.status(400).send("Deriv authorization was cancelled or denied.");
  }

  const login = pendingLogins.get(state);
  pendingLogins.delete(state);

  if (
    !code ||
    !login ||
    Date.now() - login.createdAt > 10 * 60 * 1000
  ) {
    return res.status(400).send("Invalid or expired login request.");
  }

  try {
    const response = await fetch(
      "https://auth.deriv.com/oauth2/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: APP_ID,
          code,
          code_verifier: login.verifier,
          redirect_uri: REDIRECT_URI
        })
      }
    );

    const result = await response.json();

    if (!response.ok || !result.access_token) {
      console.error("Deriv token exchange failed:", result.error || response.status);
      return res.status(400).send("Deriv login failed. Check Render logs.");
    }

    accessToken = result.access_token;
    tokenExpiresAt = Date.now() + result.expires_in * 1000;

    res.send(`
      <h1>Deriv login successful!</h1>
      <p>Your account is connected.</p>
      <p>Automatic trading is still disabled.</p>
      <a href="/status">Check connection status</a>
    `);
  } catch (err) {
    console.error("OAuth connection error:", err.message);
    res.status(500).send("Could not complete Deriv login.");
  }
});

app.get("/status", (req, res) => {
  res.json({
    server: "online",
    derivConnected: Boolean(accessToken),
    tokenExpiresAt,
    tradingEnabled: false
  });
});

app.get("/db-test", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ database: "connected" });
  } catch (error) {
    console.error("Database connection failed:", error.message);
    res.status(500).json({ database: "not connected" });
  }
});
app.listen(PORT, () => {
  console.log(`Trading bot server running on port ${PORT}`);
});
