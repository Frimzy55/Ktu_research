import express from 'express';
import { authenticateToken, authorizeRoles } from '../middlewares/authMiddleware.js';

const router = express.Router();

router.get('/admin-dashboard', authenticateToken, authorizeRoles('admin'), (req, res) => {
  res.json({ message: 'Welcome Admin 👑', user: req.user });
});

router.get('/student-dashboard', authenticateToken, authorizeRoles('student'), (req, res) => {
  res.json({ message: 'Welcome Student 🎓', user: req.user });
});

export default router;
