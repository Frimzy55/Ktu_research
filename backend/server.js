import express from "express";
import mysql from "mysql2";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";

const app = express();
app.use(cors());
app.use(express.json());

// MySQL connection
const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: "Bench123$qwert",
  database: "ktu_research"
});

db.connect((err) => {
  if (err) {
    console.error("❌ MySQL connection failed:", err);
    return;
  }
  console.log("✅ MySQL Connected!");
});

// Create table if not exists
db.query(`
CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  full_name VARCHAR(100) NOT NULL,
  email VARCHAR(100) UNIQUE NOT NULL,
  student_id VARCHAR(50) UNIQUE NOT NULL,
  password VARCHAR(255) NOT NULL,
  role ENUM('user','admin') DEFAULT 'user',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`);

const JWT_SECRET = "ktu_secret_key_123";

// Middleware to verify JWT
const verifyToken = (roles = []) => {
  return (req, res, next) => {
    const token = req.headers["authorization"]?.split(" ")[1];
    if (!token) return res.status(401).json({ message: "Access denied. No token provided." });

    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      req.user = decoded;

      if (roles.length && !roles.includes(decoded.role)) {
        return res.status(403).json({ message: "Access denied. Insufficient permissions." });
      }

      next();
    } catch (err) {
      res.status(401).json({ message: "Invalid token." });
    }
  };
};

// Signup route
app.post("/api/signup", async (req, res) => {
  const { fullName, email, studentId, password, role } = req.body;

  if (!fullName || !email || !studentId || !password) {
    return res.status(400).json({ message: "All fields are required" });
  }

  db.query(
    "SELECT * FROM users WHERE email = ? OR student_id = ?",
    [email, studentId],
    async (err, results) => {
      if (err) return res.status(500).json({ message: "Database error" });
      if (results.length > 0) {
        return res.status(400).json({ message: "User already exists" });
      }

      const hashedPassword = await bcrypt.hash(password, 10);
      db.query(
        "INSERT INTO users (full_name, email, student_id, password, role) VALUES (?, ?, ?, ?, ?)",
        [fullName, email, studentId, hashedPassword, role || "user"],
        (err) => {
          if (err) return res.status(500).json({ message: "Error saving user" });
          res.status(201).json({ message: "Account created successfully" });
        }
      );
    }
  );
});

// Login route (FIXED)
app.post("/api/login", (req, res) => {
  const { email, password } = req.body;

  db.query(
    "SELECT * FROM users WHERE email = ? OR student_id = ?",
    [email, email],
    async (err, results) => {
      if (err) return res.status(500).json({ message: "Database error" });
      if (results.length === 0) {
        return res.status(400).json({ message: "Invalid email/student ID or password" });
      }

      const user = results[0];
      const isMatch = await bcrypt.compare(password, user.password);
      if (!isMatch) {
        return res.status(400).json({ message: "Invalid email/student ID or password" });
      }

      const token = jwt.sign(
        { id: user.id, email: user.email, role: user.role },
        JWT_SECRET,
        { expiresIn: "1h" }
      );

      res.json({
        message: "Login successful",
        token,
        role: user.role,
        fullName: user.full_name
      });
    }
  );
});

// Admin-only route
app.get("/api/admin", verifyToken(["admin"]), (req, res) => {
  res.json({ message: "Welcome Admin! You have special privileges." });
});

// Single profile route (KEPT only one)
app.get("/api/profile", verifyToken(), (req, res) => {
  db.query(
    "SELECT full_name, role FROM users WHERE id = ?",
    [req.user.id],
    (err, results) => {
      if (err) return res.status(500).json({ message: "Database error" });
      if (results.length === 0) return res.status(404).json({ message: "User not found" });

      res.json({ fullName: results[0].full_name, role: results[0].role });
    }
  );
});

const PORT = 5000;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
