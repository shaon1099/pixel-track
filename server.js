const express = require("express");
const { Pool, types } = require("pg");
const { v4: uuidv4 } = require("uuid");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

const {
  DATABASE_URL,
  TOKEN_SECRET,
  ADMIN_USER,
  ADMIN_PASSWORD
} = process.env;

if (!DATABASE_URL || !TOKEN_SECRET ||
    !ADMIN_USER || !ADMIN_PASSWORD) {
  throw new Error("Required environment variables missing");
}

// PostgreSQL connection
types.setTypeParser(20, Number);

const pool = new Pool({
  connectionString: DATABASE_URL,
  max: 5,
  connectionTimeoutMillis: 30000
});

pool.on("error", () => {
  console.error("Database connection error");
});

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS pixels (
      id TEXT PRIMARY KEY,
      token TEXT NOT NULL UNIQUE,
      label TEXT NOT NULL DEFAULT '',
      campaign TEXT NOT NULL DEFAULT '',
      created_at BIGINT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS events (
      id BIGSERIAL PRIMARY KEY,
      pixel_id TEXT NOT NULL
        REFERENCES pixels(id) ON DELETE CASCADE,
      opened_at BIGINT NOT NULL,
      ip TEXT,
      user_agent TEXT,
      referer TEXT
    );

    CREATE TABLE IF NOT EXISTS webhooks (
      id TEXT PRIMARY KEY,
      url TEXT NOT NULL,
      label TEXT NOT NULL DEFAULT '',
      created_at BIGINT NOT NULL,
      last_fired_at BIGINT,
      fire_count INTEGER NOT NULL DEFAULT 0
    );

    CREATE INDEX IF NOT EXISTS idx_events_pixel_id
      ON events(pixel_id);
  `);
}

// Token generation
function makeToken(id) {
  return crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(id)
    .digest("base64url")
    .slice(0, 10);
}

// Authentication
app.use((req, res, next) => {
  if (req.method === "GET" &&
      /^\/t\/[^/]+$/.test(req.path)) {
    return next();
  }

  const expected = "Basic " + Buffer.from(
    ADMIN_USER + ":" + ADMIN_PASSWORD
  ).toString("base64");

  const hash = value =>
    crypto.createHash("sha256").update(value).digest();

  if (crypto.timingSafeEqual(
    hash(req.headers.authorization || ""),
    hash(expected)
  )) {
    res.set("Cache-Control", "no-store");
    return next();
  }

  res.set("WWW-Authenticate", 'Basic realm="Pixel Track"');
  res.status(401).send("Authentication required");
});

app.use(express.json({ limit: "32kb" }));
app.use(express.static(path.join(__dirname, "public")));

// Async route error handling
const route = fn => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

// Transparent tracking image
const PIXEL_GIF = Buffer.from(
  "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7",
  "base64"
);

// Rate limiting
const recent = new Map();

setInterval(() => {
  for (const [key, time] of recent) {
    if (Date.now() - time >= 60000) {
      recent.delete(key);
    }
  }
}, 60000).unref();

// Public tracking endpoint
app.get("/t/:token", route(async (req, res) => {
  const result = await pool.query(
    "SELECT id FROM pixels WHERE token = $1",
    [req.params.token]
  );

  const pixel = result.rows[0];

  if (pixel) {
    const key = pixel.id;
    const now = Date.now();

    if (now - (recent.get(key) || 0) >= 60000) {
      await pool.query(
        `INSERT INTO events (pixel_id, opened_at)
         VALUES ($1, $2)`,
        [pixel.id, now]
      );

      recent.set(key, now);
    }
  }

  res.set({
    "Content-Type": "image/gif",
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Pragma": "no-cache",
    "Expires": "0"
  });

  res.send(PIXEL_GIF);
}));

// Create tracked pixel
app.post("/api/pixels", route(async (req, res) => {
  const label = String(req.body?.label || "");
  const campaign = String(req.body?.campaign || "");
  const id = uuidv4();
  const token = makeToken(id);

  await pool.query(
    `INSERT INTO pixels
     (id, token, label, campaign, created_at)
     VALUES ($1, $2, $3, $4, $5)`,
    [id, token, label, campaign, Date.now()]
  );

  res.status(201).json({ id, token, label, campaign });
}));

// List tracked pixels
app.get("/api/pixels", route(async (req, res) => {
  const result = await pool.query(`
    SELECT p.*,
      COUNT(e.id) AS open_count,
      MIN(e.opened_at) AS first_opened_at,
      MAX(e.opened_at) AS last_opened_at
    FROM pixels p
    LEFT JOIN events e ON e.pixel_id = p.id
    GROUP BY p.id
    ORDER BY p.created_at DESC
  `);

  res.json(result.rows);
}));

// Get individual pixel
app.get("/api/pixels/:id", route(async (req, res) => {
  const result = await pool.query(
    "SELECT * FROM pixels WHERE id = $1",
    [req.params.id]
  );

  if (!result.rows.length) {
    return res.status(404).json({
      error: "Pixel not found"
    });
  }

  const events = await pool.query(
    `SELECT * FROM events
     WHERE pixel_id = $1
     ORDER BY opened_at DESC LIMIT 100`,
    [req.params.id]
  );

  res.json({
    ...result.rows[0],
    events: events.rows
  });
}));

// NEW: Edit or relabel a pixel
app.patch("/api/pixels/:id", route(async (req, res) => {
  const { label, campaign } = req.body || {};

  if (typeof label !== "string" ||
      typeof campaign !== "string") {
    return res.status(400).json({
      error: "Label and campaign are required"
    });
  }

  const result = await pool.query(
    `UPDATE pixels
     SET label = $1, campaign = $2
     WHERE id = $3
     RETURNING *`,
    [label.trim(), campaign.trim(), req.params.id]
  );

  if (!result.rows.length) {
    return res.status(404).json({
      error: "Pixel not found"
    });
  }

  res.json(result.rows[0]);
}));

// Delete tracked pixel and its events
app.delete("/api/pixels/:id", route(async (req, res) => {
  const result = await pool.query(
    "DELETE FROM pixels WHERE id = $1",
    [req.params.id]
  );

  if (!result.rowCount) {
    return res.status(404).json({
      error: "Pixel not found"
    });
  }

  res.json({ success: true });
}));

// Dashboard statistics
app.get("/api/stats", route(async (req, res) => {
  const result = await pool.query(`
    SELECT
      (SELECT COUNT(*) FROM pixels) AS total_pixels,
      (SELECT COUNT(*) FROM events) AS total_opens,
      (SELECT COUNT(DISTINCT pixel_id)
       FROM events) AS pixels_with_opens
  `);

  res.json(result.rows[0]);
}));

// Webhook configuration disabled for now
app.get("/api/webhooks", (req, res) => {
  res.json([]);
});

app.post("/api/webhooks", (req, res) => {
  res.status(403).json({
    error: "Webhooks are disabled"
  });
});

app.delete("/api/webhooks/:id", (req, res) => {
  res.status(403).json({
    error: "Webhooks are disabled"
  });
});

// Error handling
app.use((err, req, res, next) => {
  console.error("Request failed:", err.code || err.name);

  if (res.headersSent) return next(err);

  res.status(500).json({
    error: "Internal server error"
  });
});

// Start server after connecting to Neon
initDB()
  .then(() => {
    console.log("Neon PostgreSQL connected successfully");

    app.listen(PORT, () => {
      console.log(`Pixel Track running on port ${PORT}`);
    });
  })
  .catch(() => {
    console.error("PostgreSQL initialization failed");
    process.exit(1);
  });

module.exports = app;
