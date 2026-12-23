
const express = require("express");
const cors = require("cors");
const app = express();

app.use(cors());
app.use(express.json());

let users = [];

app.get("/", (req, res) => {
  res.send("5600 FOLLOWERS Backend Online");
});

app.post("/register", (req, res) => {
  const { username, password, mobile } = req.body;

  if (!username || !password || !mobile) {
    return res.status(400).json({
      success: false,
      message: "All fields required"
    });
  }

  if (users.find(u => u.username === username)) {
    return res.status(409).json({
      success: false,
      message: "Username already exists"
    });
  }

  users.push({
    username,
    password,
    mobile,
    coins: 0
  });

  res.json({
    success: true,
    message: "Account created"
  });
});

app.post("/login", (req, res) => {
  const { username, password } = req.body;

  const user = users.find(
    u => u.username === username && u.password === password
  );

  if (!user) {
    return res.status(401).json({
      success: false,
      message: "Invalid login"
    });
  }

  res.json({
    success: true,
    username: user.username,
    coins: user.coins
  });
});

app.get("/health", (req, res) => {
  res.json({ status: "online" });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log("5600 FOLLOWERS server running");
});
