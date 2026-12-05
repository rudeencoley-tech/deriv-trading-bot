
import express from "express";
import WebSocket from "ws";

const app = express();
const PORT = process.env.PORT || 3000;

app.get("/", (req, res) => {
  res.send("Deriv Trading Bot is running. Demo mode only.");
});

app.get("/health", (req, res) => {
  res.json({ status: "online", trading: "disabled", mode: "demo" });
});

const server = app.listen(PORT, () => {
  console.log(`Bot server running on port ${PORT}`);
});

// Demo-only connection to Deriv's public price feed.
// This does not authorize an account or place trades.
const deriv = new WebSocket(
  "wss://ws.derivws.com/websockets/v3?app_id=1089",
  {
    handshakeTimeout: 20000
  }
);
deriv.on("open", () => {
  console.log("Connected to Deriv price feed");
  deriv.send(JSON.stringify({
    ticks: "R_100",
    subscribe: 1
  }));
});

deriv.on("message", (data) => {
  try {
    const message = JSON.parse(data.toString());
    if (message.tick) {
      console.log("R_100 price:", message.tick.quote);
    }
  } catch (error) {
    console.error("Could not read price update");
  }
});

deriv.on("error", (error) => {
  console.error("Deriv connection error:", error.message);
});

process.on("SIGTERM", () => {
  deriv.close();
  server.close();
});
