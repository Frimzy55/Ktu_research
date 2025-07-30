import bcrypt from "bcryptjs";
import db from "../db.js";

export const signup = (req, res) => {
  const { fullName, email, studentId, password } = req.body;

  if (!fullName || !email || !studentId || !password) {
    return res.status(400).json({ message: "All fields are required" });
  }

  // Check if user exists
  db.query(
    "SELECT * FROM users WHERE email = ? OR student_id = ?",
    [email, studentId],
    async (err, results) => {
      if (err) return res.status(500).json({ message: "Database error" });
      if (results.length > 0)
        return res.status(400).json({ message: "User already exists" });

      // Hash password
      const hashedPassword = await bcrypt.hash(password, 10);

      // Insert user
      db.query(
        "INSERT INTO users (full_name, email, student_id, password) VALUES (?, ?, ?, ?)",
        [fullName, email, studentId, hashedPassword],
        (err) => {
          if (err) return res.status(500).json({ message: "Error saving user" });
          res.status(201).json({ message: "User registered successfully" });
        }
      );
    }
  );
};
