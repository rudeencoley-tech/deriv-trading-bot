
import express from "express";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import WebSocket from "ws";
import crypto from "node:crypto";
import pg from "pg";
import { fileURLToPath } from "node:url";
import path from "node:path";

const app = express();
const PORT = process.env.PORT || 3000;
const { Pool } = pg;

const APP_ID = "359E8y7qteICMmnb8xZly";
const REDIRECT_URI = "https://deriv-trading-bot-1-0c2p.onrender.com/auth/callback";
const API_BASE = "https://api.derivws.com";

const SESSION_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const OAUTH_MAX_AGE_MS = 10 * 60 * 1000;

const SESSION_COOKIE = "redeen_session";
const OAUTH_COOKIE = "redeen_oauth";

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is not configured.");
}

if (!/^[a-fA-F0-9]{64}$/.test(process.env.TOKEN_ENCRYPTION_KEY || "")) {
  throw new Error("TOKEN_ENCRYPTION_KEY must be 64 hexadecimal characters.");
}

const encryptionKey = Buffer.from(process.env.TOKEN_ENCRYPTION_KEY, "hex");

if (!/^[a-fA-F0-9]{64}$/.test(process.env.COOKIE_SIGNING_KEY || "")) {
  throw new Error("COOKIE_SIGNING_KEY must be 64 hexadecimal characters.");
}

const cookieSigningKey = Buffer.from(process.env.COOKIE_SIGNING_KEY, "hex");
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

const here = path.dirname(fileURLToPath(import.meta.url));

const sha256 = value =>
  crypto.createHash("sha256").update(value).digest("hex");

const sign = value =>
  crypto.createHmac("sha256", cookieSigningKey)
    .update(value)
    .digest("base64url");

function encrypt(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey, iv);

  const ciphertext = Buffer.concat([
    cipher.update(value, "utf8"),
    cipher.final()
  ]);

  return {
    ciphertext: ciphertext.toString("base64"),
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64")
  };
}

function decrypt(record) {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    encryptionKey,
    Buffer.from(record.iv, "base64")
  );

  decipher.setAuthTag(Buffer.from(record.tag, "base64"));

  return Buffer.concat([
    decipher.update(Buffer.from(record.ciphertext, "base64")),
    decipher.final()
  ]).toString("utf8");
}

function setSignedCookie(res, name, value, seconds) {
  const signed = `${value}.${sign(value)}`;

  res.append(
    "Set-Cookie",
    `${name}=${encodeURIComponent(signed)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${seconds}`
  );
}

function readSignedCookie(req, name) {
  const cookies = req.headers.cookie || "";
  const item = cookies.split(";").find(part =>
    part.trim().startsWith(name + "=")
  );

  if (!item) return null;

  let raw;

  try {
    raw = decodeURIComponent(item.trim().slice(name.length + 1));
  } catch {
    return null;
  }

  const dot = raw.lastIndexOf(".");
  if (dot <= 0) return null;

  const value = raw.slice(0, dot);
  const supplied = Buffer.from(raw.slice(dot + 1));
  const expected = Buffer.from(sign(value));

  if (
    supplied.length !== expected.length ||
    !crypto.timingSafeEqual(supplied, expected)
  ) {
    return null;
  }

  return value;
}

function clearCookie(res, name) {
  res.append(
    "Set-Cookie",
    `${name}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`
  );
}

function sendError(res, status, message) {
  return res.status(status).send(`
    <!doctype html>
    <html>
      <head>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Redeen Bot</title>
      </head>
      <body style="font-family:Arial;padding:32px;background:#101827;color:white">
        <h2>Connection not completed</h2>
        <p>${message}</p>
        <a style="color:#8ab4ff" href="/">Return to dashboard</a>
      </body>
    </html>
  `);
}

async function initialiseDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS redeen_sessions (
      session_hash TEXT PRIMARY KEY,
      token_ciphertext TEXT NOT NULL,
      token_iv TEXT NOT NULL,
      token_tag TEXT NOT NULL,
      account_id TEXT NOT NULL,
      account_type TEXT NOT NULL CHECK (account_type = 'real'),
      balance NUMERIC,
      currency TEXT,
      token_expires_at TIMESTAMPTZ NOT NULL,
      session_expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
emergency_stop_active BOOLEAN NOT NULL DEFAULT TRUE
    );
    ALTER TABLE redeen_sessions
ADD COLUMN IF NOT EXISTS emergency_stop_active BOOLEAN NOT NULL DEFAULT TRUE;

    CREATE TABLE IF NOT EXISTS redeen_oauth_pending (
      state_hash TEXT PRIMARY KEY,
      browser_hash TEXT NOT NULL,
      verifier_ciphertext TEXT NOT NULL,
      verifier_iv TEXT NOT NULL,
      verifier_tag TEXT NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL
    );

    CREATE INDEX IF NOT EXISTS redeen_sessions_expiry_idx
    ON redeen_sessions(session_expires_at);

    CREATE INDEX IF NOT EXISTS redeen_oauth_expiry_idx
    ON redeen_oauth_pending(expires_at);
  `);

  await pool.query(
    "DELETE FROM redeen_oauth_pending WHERE expires_at < NOW()"
  );

  await pool.query(`
    DELETE FROM redeen_sessions
    WHERE session_expires_at < NOW()
    OR token_expires_at < NOW()
  `);
}


async function getSession(req) {
  const sessionId = readSignedCookie(req, SESSION_COOKIE);
  if (!sessionId) return null;

  const result = await pool.query(
    `SELECT * FROM redeen_sessions
     WHERE session_hash = $1
     AND session_expires_at > NOW()
     AND token_expires_at > NOW()
     AND account_type = 'real'`,
    [sha256(sessionId)]
  );

  return result.rows[0] || null;
}

app.use(helmet({
  contentSecurityPolicy: false
}));
app.set("trust proxy", 1);
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false }));
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: {
    error: "Too many login attempts. Please try again later."
  }
});

app.use("/login", loginLimiter);
app.use("/auth/callback", loginLimiter);

app.get("/", (req, res) =>
  res.sendFile(path.join(here, "dashboard.html"))
);

app.get("/manifest.json", (req, res) =>
  res.sendFile(path.join(here, "manifest.json"))
);

app.get("/sw.js", (req, res) =>
  res.sendFile(path.join(here, "sw.js"))
);

app.get("/icons/redeen-app-icon-192.png", (req, res) =>
  res.sendFile(path.join(here, "icons/redeen-app-icon-192.png"))
);

app.get("/icons/redeen-app-icon-512.png", (req, res) =>
  res.sendFile(path.join(here, "icons/redeen-app-icon-512.png"))
);

app.get("/login", async (req, res) => {
  try {
    const verifier = crypto.randomBytes(48).toString("base64url");

    const challenge = crypto.createHash("sha256")
      .update(verifier)
      .digest("base64url");

    const state = crypto.randomBytes(32).toString("hex");
    const browserId = crypto.randomBytes(32).toString("hex");

    const encryptedVerifier = encrypt(verifier);
    const expiresAt = new Date(Date.now() + OAUTH_MAX_AGE_MS);

    await pool.query(
      "DELETE FROM redeen_oauth_pending WHERE expires_at < NOW()"
    );

    await pool.query(
      `INSERT INTO redeen_oauth_pending
       (state_hash, browser_hash, verifier_ciphertext,
        verifier_iv, verifier_tag, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        sha256(state),
        sha256(browserId),
        encryptedVerifier.ciphertext,
        encryptedVerifier.iv,
        encryptedVerifier.tag,
        expiresAt
      ]
    );

    setSignedCookie(res, OAUTH_COOKIE, browserId, 600);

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
  } catch (error) {
    console.error("Login start failed:", error.message);
    sendError(res, 500, "Could not start Deriv login. Please try again.");
  }
});

app.get("/auth/callback", async (req, res) => {
  const { code, state, error } = req.query;

  if (error) {
    clearCookie(res, OAUTH_COOKIE);
    return sendError(res, 400, "Deriv authorization was cancelled or denied.");
  }

  if (typeof code !== "string" || typeof state !== "string") {
    clearCookie(res, OAUTH_COOKIE);
    return sendError(res, 400, "The Deriv login response was incomplete.");
  }

  try {
    const browserId = readSignedCookie(req, OAUTH_COOKIE);

    if (!browserId) {
      return sendError(
        res,
        400,
        "Your login session could not be verified. Please start again."
      );
    }

    const pendingResult = await pool.query(
      `DELETE FROM redeen_oauth_pending
       WHERE state_hash = $1
       AND browser_hash = $2
       AND expires_at > NOW()
       RETURNING verifier_ciphertext, verifier_iv, verifier_tag`,
      [sha256(state), sha256(browserId)]
    );

    clearCookie(res, OAUTH_COOKIE);

    if (pendingResult.rowCount !== 1) {
      return sendError(
        res,
        400,
        "This login request expired or could not be verified. Please try again."
      );
    }

    const pendingLogin = pendingResult.rows[0];

    const verifier = decrypt({
      ciphertext: pendingLogin.verifier_ciphertext,
      iv: pendingLogin.verifier_iv,
      tag: pendingLogin.verifier_tag
    });
    const tokenResponse = await fetch(
      "https://auth.deriv.com/oauth2/token",
      {
       method: "POST",
headers: {
  "Content-Type": "application/x-www-form-urlencoded"
},
signal: AbortSignal.timeout(10000),
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: APP_ID,
          code,
          code_verifier: verifier,
          redirect_uri: REDIRECT_URI
        })
      }
    );

    const tokenResult = await tokenResponse.json();

    if (
      !tokenResponse.ok ||
      typeof tokenResult.access_token !== "string" ||
      !Number.isFinite(Number(tokenResult.expires_in))
    ) {
      console.error(
        "Deriv token exchange failed:",
        tokenResult.error || tokenResponse.status
      );

      return sendError(
        res,
        400,
        "Deriv could not complete authorization. Please try connecting again."
      );
    }

    const accountsResponse = await fetch(
  `${API_BASE}/trading/v1/options/accounts`,
  {
    headers: {
      Authorization: `Bearer ${tokenResult.access_token}`
    },
    signal: AbortSignal.timeout(10000)
  }
);
    const accountsResult = await accountsResponse.json();

    if (!accountsResponse.ok || !Array.isArray(accountsResult.data)) {
      console.error(
        "Deriv account verification failed:",
        accountsResponse.status
      );

      return sendError(
        res,
        502,
        "Deriv could not verify your trading accounts. No token was saved."
      );
    }

    const realAccounts = accountsResult.data.filter(account =>
      account &&
      account.account_type === "real" &&
      account.status === "active" &&
      typeof account.account_id === "string" &&
      account.account_id.length > 0
    );

    if (realAccounts.length === 0) {
      return sendError(
        res,
        403,
        "No active real Options account was found. Demo accounts are not accepted."
      );
    }

    if (realAccounts.length > 1) {
      return sendError(
        res,
        409,
        "More than one active real Options account was found. Account selection must be added before login can finish safely."
      );
    }

    const account = realAccounts[0];

    const tokenExpiry =
      Date.now() + Number(tokenResult.expires_in) * 1000;

    const sessionExpiry = Math.min(
      Date.now() + SESSION_MAX_AGE_MS,
      tokenExpiry
    );

    if (!Number.isFinite(tokenExpiry) || tokenExpiry <= Date.now()) {
      return sendError(res, 400, "Deriv returned an invalid token expiry.");
    }

    const sessionId = crypto.randomBytes(32).toString("hex");
    const encryptedToken = encrypt(tokenResult.access_token);

    await pool.query(
      `INSERT INTO redeen_sessions
       (session_hash, token_ciphertext, token_iv, token_tag,
        account_id, account_type, balance, currency,
        token_expires_at, session_expires_at)
       VALUES ($1, $2, $3, $4, $5, 'real', $6, $7, $8, $9)`,
      [
        sha256(sessionId),
        encryptedToken.ciphertext,
        encryptedToken.iv,
        encryptedToken.tag,
        account.account_id,
        account.balance ?? null,
        account.currency ?? null,
        new Date(tokenExpiry),
        new Date(sessionExpiry)
      ]
    );

    setSignedCookie(
      res,
      SESSION_COOKIE,
      sessionId,
      Math.max(1, Math.floor((sessionExpiry - Date.now()) / 1000))
    );

    res.redirect("/?connected=1");
  } catch (err) {
    console.error("OAuth callback failed:", err.message);
    sendError(
      res,
      500,
      "Could not safely finish Deriv login. Please try again."
    );
  }
});

async function getLiveDerivBalance(session) {
  if (session.account_type !== "real") {
    throw new Error("Only real accounts are accepted.");
  }

  const accessToken = decrypt({
    ciphertext: session.token_ciphertext,
    iv: session.token_iv,
    tag: session.token_tag
  });

  const otpResponse = await fetch(
    `${API_BASE}/trading/v1/options/accounts/${encodeURIComponent(session.account_id)}/otp`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`
      }
    }
  );

  if (!otpResponse.ok) {
    throw new Error("Could not authenticate the balance connection.");
  }

  const otpResult = await otpResponse.json();
  const wsUrl = otpResult?.data?.url;

 let validatedWsUrl;

try {
  validatedWsUrl = new URL(wsUrl);
} catch {
  throw new Error("Deriv returned an invalid connection URL.");
}

if (
  validatedWsUrl.protocol !== "wss:" ||
  validatedWsUrl.hostname !== "api.derivws.com" ||
  validatedWsUrl.pathname !== "/trading/v1/options/ws/real" ||
  validatedWsUrl.username ||
  validatedWsUrl.password ||
  validatedWsUrl.port ||
  validatedWsUrl.hash
) {
  throw new Error("Deriv did not return a valid real-account connection.");
}
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(validatedWsUrl.toString());
    let finished = false;

    const timeout = setTimeout(() => {
      finish(new Error("Deriv balance request timed out."));
    }, 10000);

    function finish(error, result) {
      if (finished) return;
      finished = true;
      clearTimeout(timeout);

      try {
        ws.close();
      } catch {}

      if (error) reject(error);
      else resolve(result);
    }

    ws.on("open", () => {
      ws.send(JSON.stringify({
  balance: 1,
  subscribe: 0,
  req_id: 1
      }));
    });

    ws.on("message", (raw) => {
      let message;

      try {
        message = JSON.parse(raw.toString());
      } catch {
        return finish(new Error("Invalid balance response."));
      }

      if (message.error) {
        return finish(new Error("Deriv rejected the balance request."));
      }

      if (
        message.msg_type === "balance" &&
        message.balance &&
        Number.isFinite(Number(message.balance.balance)) &&
        message.balance.currency
      ) {
        finish(null, {
          balance: Number(message.balance.balance),
          currency: String(message.balance.currency)
        });
      }
    });

    ws.on("error", () => {
      finish(new Error("Deriv balance connection failed."));
    });

       ws.on("close", () => {
      if (!finished) {
        finish(new Error("Deriv closed the balance connection."));
      }
    });
  });
}


/*
 * Redeen authenticated trading connection.
 * Connection verification only.
 * Real order execution remains disabled.
 */
async function createTradingConnection(session) {
  if (!session || session.account_type !== "real") {
    throw new Error("A valid real account is required.");
  }

  if (session.emergency_stop_active !== false) {
    throw new Error("Emergency Stop is active.");
  }

  const accessToken = decrypt({
    ciphertext: session.token_ciphertext,
    iv: session.token_iv,
    tag: session.token_tag
  });

  const otpResponse = await fetch(
    `${API_BASE}/trading/v1/options/accounts/${encodeURIComponent(session.account_id)}/otp`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`
      },
      signal: AbortSignal.timeout(10000)
    }
  );

  if (!otpResponse.ok) {
    throw new Error("Could not obtain a trading connection.");
  }

  const otpResult = await otpResponse.json();
  const wsUrl = otpResult?.data?.url;

  let validatedWsUrl;

  try {
    validatedWsUrl = new URL(wsUrl);
  } catch {
    throw new Error("Invalid Deriv connection URL.");
  }

  if (
    validatedWsUrl.protocol !== "wss:" ||
    validatedWsUrl.hostname !== "api.derivws.com" ||
    validatedWsUrl.pathname !== "/trading/v1/options/ws/real" ||
    validatedWsUrl.username ||
    validatedWsUrl.password ||
    validatedWsUrl.port ||
    validatedWsUrl.hash
  ) {
    throw new Error("Invalid real-account connection endpoint.");
  }

  const ws = new WebSocket(validatedWsUrl.toString());

  return new Promise((resolve, reject) => {
  let finished = false;
  const requestId = 731;

  const timeout = setTimeout(() => {
    finish(new Error("Deriv account verification timed out."));
  }, 10000);

  function finish(error, result) {
    if (finished) return;

    finished = true;
    clearTimeout(timeout);

    if (error) {
      try {
        ws.close();
      } catch {}

      reject(error);
    } else {
      resolve(result);
    }
  }

  ws.on("open", () => {
    ws.send(JSON.stringify({
      balance: 1,
      subscribe: 0,
      req_id: requestId
    }));
  });

  ws.on("message", (rawMessage) => {
    let message;

    try {
      message = JSON.parse(rawMessage.toString());
    } catch {
      return;
    }

    if (message.error) {
      finish(new Error("Deriv account verification failed."));
      return;
    }

    if (
      message.msg_type === "balance" &&
      message.req_id === requestId
    ) {
      finish(null, {
        connected: true,
        verified: true,
        accountId: session.account_id,
        balance: message.balance?.balance,
        currency: message.balance?.currency,
        tradingEnabled: false,
        socket: ws
      });
    }
  });

  ws.on("error", () => {
    finish(new Error("Trading connection failed."));
  });

  ws.on("close", () => {
    if (!finished) {
      finish(new Error("Deriv closed the trading connection."));
    }
  });
});
}

app.get("/status", async (req, res) => {
  try {
    const session = await getSession(req);

    if (!session) {
      clearCookie(res, SESSION_COOKIE);

      return res.json({
        server: "online",
        derivConnected: false,
        tradingEnabled: false
      });
    }

    const balance = await getLiveDerivBalance(session);

    return res.json({
      server: "online",
      derivConnected: true,
      accountType: "real",
      balance: balance.balance,
      currency: balance.currency,
      emergencyStopActive: session.emergency_stop_active === true,
      tradingEnabled: false
    });

  } catch (error) {
    console.error("Status check failed:", error.message);

    return res.status(500).json({
      server: "online",
      derivConnected: false,
      tradingEnabled: false,
      error: "Unable to retrieve account status."
    });
  }
});

// Redeen trade safety validation.
// Validation only: real trade execution remains disabled.
async function validateTradeRequest(req) {
  try {
    const session = await getSession(req);

    if (!session || session.account_type !== "real") {
      return {
        allowed: false,
        reason: "A valid real Deriv account is required."
      };
    }

    if (session.emergency_stop_active !== false) {
      return {
        allowed: false,
        reason: "Emergency Stop is active."
      };
    }

    return {
      allowed: false,
      reason: "Trade execution is disabled."
    };

  } catch (error) {
    console.error("Trade validation failed:", error.message);

    return {
      allowed: false,
      reason: "Trade validation failed. Request rejected."
    };
  }
}

app.post("/emergency-stop", async (req, res) => {
  try {
    // Accept requests only from this bot's website.
  const expectedOrigin = new URL(REDIRECT_URI).origin;

  if (req.get("origin") !== expectedOrigin) {
    return res.status(403).json({
      emergencyStopConfirmed: false,
      tradingEnabled: false,
      error: "Request origin could not be verified."
    });
  }
    // Verify the user's active real Deriv session.
    const session = await getSession(req);

    if (!session) {
      return res.status(401).json({
        emergencyStopConfirmed: false,
        tradingEnabled: false,
        error: "A valid real Deriv session is required."
      });
    }

       const sessionId = readSignedCookie(req, SESSION_COOKIE);

    if (!sessionId) {
      return res.status(401).json({
        emergencyStopConfirmed: false,
        tradingEnabled: false,
        error: "Valid session cookie required."
      });
    }
    // Activate Emergency Stop for this session only.
    const result = await pool.query(
      `UPDATE redeen_sessions
       SET emergency_stop_active = TRUE
       WHERE session_hash = $1
       AND account_type = 'real'
       RETURNING emergency_stop_active`,
      [sha256(sessionId)]
    );

    if (result.rowCount !== 1) {
      return res.status(404).json({
        emergencyStopConfirmed: false,
        tradingEnabled: false,
        error: "Session could not be updated."
      });
    }

    return res.json({
      emergencyStopActive: true,
      tradingEnabled: false,
      message: "Emergency Stop activated."
    });

  } catch (error) {
    console.error("Emergency Stop failed:", error.message);

    return res.status(500).json({
      emergencyStopConfirmed: false,
      tradingEnabled: false,
      error: "Could not confirm Emergency Stop activation."
    });
  }
});

app.post("/disconnect", async (req, res) => {
  try {
        const expectedOrigin = new URL(REDIRECT_URI).origin;

    if (req.get("origin") !== expectedOrigin) {
      return res.status(403).json({
        disconnected: false,
        error: "Request origin could not be verified."
      });
    }
   const session = await getSession(req);

if (!session) {
  clearCookie(res, SESSION_COOKIE);
  return res.status(401).json({
    disconnected: false,
    error: "A valid session is required."
  });
}
    const sessionId = readSignedCookie(req, SESSION_COOKIE);

if (!sessionId) {
  clearCookie(res, SESSION_COOKIE);
  return res.status(401).json({
    disconnected: false,
    error: "Valid session cookie required."
  });
}

await pool.query(
  "DELETE FROM redeen_sessions WHERE session_hash = $1",
  [sha256(sessionId)]
);
    clearCookie(res, SESSION_COOKIE);

    res.json({
      disconnected: true,
      tradingEnabled: false
    });
  } catch (error) {
    console.error("Disconnect failed:", error.message);
    res.status(500).json({ disconnected: false });
  }
});

async function start() {
  await initialiseDatabase();

  app.listen(PORT, () => {
    console.log(`Redeen Smart Trading Bot server running on port ${PORT}`);
  });
}

start().catch(error => {
  console.error("Server startup failed:", error.message);
  process.exit(1);
});
