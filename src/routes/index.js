const express = require('express');
const router = express.Router();

const authRoutes = require('./auth');

// Health check
router.get('/health', (req, res) => {
  res.status(200).json({
    success: true,
    message: 'Server is running',
    timestamp: new Date().toISOString(),
    environment: process.env.NODE_ENV,
  });
});

// Auth routes
router.use('/auth', authRoutes);

module.exports = router;
