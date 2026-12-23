
const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");

const app = express();

app.use(cors());
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

const JWT_SECRET = process.env.JWT_SECRET;

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100
});

app.use(limiter);

// Create database tables
async function setupDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(50) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      mobile VARCHAR(20) UNIQUE NOT NULL,
      coins BIGINT DEFAULT 0,
      status VARCHAR(20) DEFAULT 'active',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS wallets (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT UNIQUE REFERENCES users(id),
      balance BIGINT DEFAULT 0,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS transactions (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT REFERENCES users(id),
      amount BIGINT NOT NULL,
      type VARCHAR(30) NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS tasks (
      id BIGSERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      reward BIGINT DEFAULT 0,
      status VARCHAR(20) DEFAULT 'active'
    );

    CREATE TABLE IF NOT EXISTS admins (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(50) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    );
  `);
}

// Check server
app.get("/", (req, res) => {
  res.send("5600 FOLLOWERS Backend Online");
});

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "online", database: "connected" });
  } catch (error) {
    res.status(500).json({ status: "error", database: "disconnected" });
  }
});

// Authentication middleware
function authenticate(req, res, next) {
  const header = req.headers.authorization;

  if (!header || !header.startsWith("Bearer ")) {
    return res.status(401).json({ success: false, message: "Login required" });
  }

  try {
    req.user = jwt.verify(header.split(" ")[1], JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ success: false, message: "Invalid or expired token" });
  }
}

// Register
app.post("/register", async (req, res) => {
  const { username, password, mobile } = req.body;

  if (!username || !password || !mobile) {
    return res.status(400).json({
      success: false,
      message: "Username, password and mobile required"
    });
  }

  if (password.length < 8) {
    return res.status(400).json({
      success: false,
      message: "Password must be at least 8 characters"
    });
  }

  if (!/^[0-9+ -]{8,20}$/.test(mobile)) {
    return res.status(400).json({
      success: false,
      message: "Invalid mobile number"
    });
  }

  const cleanUsername = username.trim();

  if (!/^[a-zA-Z0-9_]{3,50}$/.test(cleanUsername)) {
    return res.status(400).json({
      success: false,
      message: "Username must be 3-50 letters, numbers or underscores"
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await client.query(
      `INSERT INTO users (username, password_hash, mobile)
       VALUES ($1, $2, $3)
       RETURNING id, username, coins`,
      [cleanUsername, passwordHash, mobile.trim()]
    );

    const user = result.rows[0];

    await client.query(
      "INSERT INTO wallets (user_id, balance) VALUES ($1, 0)",
      [user.id]
    );

    await client.query("COMMIT");

    const token = jwt.sign(
      { id: user.id, username: user.username },
      JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.status(201).json({
      success: true,
      message: "Account created",
      token,
      user
    });

  } catch (error) {
    await client.query("ROLLBACK");

    if (error.code === "23505") {
      return res.status(409).json({
        success: false,
        message: "Username or mobile already registered"
      });
    }

    console.error(error);
    res.status(500).json({ success: false, message: "Registration failed" });

  } finally {
    client.release();
  }
});

// Login
app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({
      success: false,
      message: "Username and password required"
    });
  }

  try {
    const result = await pool.query(
      "SELECT * FROM users WHERE username = $1",
      [username.trim()]
    );

    if (!result.rows.length) {
      return res.status(401).json({
        success: false,
        message: "Invalid username or password"
      });
    }

    const user = result.rows[0];

    if (user.status !== "active") {
      return res.status(403).json({
        success: false,
        message: "Account is blocked"
      });
    }

    const valid = await bcrypt.compare(password, user.password_hash);

    if (!valid) {
      return res.status(401).json({
        success: false,
        message: "Invalid username or password"
      });
    }

    const token = jwt.sign(
      { id: user.id, username: user.username },
      JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.json({
      success: true,
      message: "Login successful",
      token,
      user: {
        id: user.id,
        username: user.username,
        coins: user.coins
      }
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({ success: false, message: "Login failed" });
  }
});

// User profile
app.get("/me", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, username, mobile, coins, status, created_at
       FROM users WHERE id = $1`,
      [req.user.id]
    );

    if (!result.rows.length) {
      return res.status(404).json({ success: false, message: "User not found" });
    }

    res.json({ success: true, user: result.rows[0] });

  } catch (error) {
    res.status(500).json({ success: false, message: "Could not load profile" });
  }
});

// Wallet
app.get("/wallet", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT balance FROM wallets WHERE user_id = $1",
      [req.user.id]
    );

    res.json({
      success: true,
      balance: result.rows[0]?.balance || 0
    });

  } catch (error) {
    res.status(500).json({ success: false, message: "Wallet error" });
  }
});

// Wallet transactions
app.get("/transactions", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT amount, type, created_at
       FROM transactions
       WHERE user_id = $1
       ORDER BY created_at DESC`,
      [req.user.id]
    );

    res.json({ success: true, transactions: result.rows });

  } catch (error) {
    res.status(500).json({ success: false, message: "Transaction error" });
  }
});

// Active tasks
app.get("/tasks", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, title, reward FROM tasks WHERE status = 'active' ORDER BY id DESC"
    );

    res.json({ success: true, tasks: result.rows });

  } catch (error) {
    res.status(500).json({ success: false, message: "Tasks error" });
  }
});

// Start server
async function start() {
  if (!process.env.DATABASE_URL || !JWT_SECRET) {
    throw new Error("DATABASE_URL and JWT_SECRET environment variables are required");
  }

  await setupDatabase();

  const PORT = process.env.PORT || 3000;

  app.listen(PORT, () => {
    console.log("5600 FOLLOWERS Backend is running");
  });
}

start().catch(error => {
  console.error("Server startup failed:", error);
  process.exit(1);
});

