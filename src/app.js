const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const AuthService = require('./auth/auth.service');
const { authenticate, authorize } = require('./middleware/auth.middleware');
require('express-async-errors');

const app = express();

// Middleware
app.use(helmet());
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// In-memory user store (replace with database in production)
const users = [
  {
    id: '1',
    email: 'user@example.com',
    password: '$2a$10$Xc5bZJ3G5b7J8K9L0M1N2O', // Hashed "password123"
    role: 'user'
  },
  {
    id: '2',
    email: 'admin@example.com',
    password: '$2a$10$Xc5bZJ3G5b7J8K9L0M1N2O', // Hashed "admin123"
    role: 'admin'
  }
];

// Initialize users with hashed passwords
(async () => {
  const hashedUserPassword = await AuthService.hashPassword('password123');
  const hashedAdminPassword = await AuthService.hashPassword('admin123');
  
  users[0].password = hashedUserPassword;
  users[1].password = hashedAdminPassword;
})();

/**
 * @route POST /api/auth/register
 * @desc Register a new user
 */
app.post('/api/auth/register', async (req, res) => {
  const { email, password, role = 'user' } = req.body;

  // Validation
  if (!email || !password) {
    return res.status(400).json({
      success: false,
      error: 'Email and password are required'
    });
  }

  // Check if user already exists
  const existingUser = users.find(user => user.email === email);
  if (existingUser) {
    return res.status(409).json({
      success: false,
      error: 'User already exists'
    });
  }

  // Create new user
  const newUser = {
    id: (users.length + 1).toString(),
    email,
    password: await AuthService.hashPassword(password),
    role
  };

  users.push(newUser);

  // Generate tokens
  const accessToken = await AuthService.generateToken({
    userId: newUser.id,
    email: newUser.email,
    role: newUser.role
  });

  const refreshToken = await AuthService.generateRefreshToken({
    userId: newUser.id,
    email: newUser.email
  });

  // Remove password from response
  const { password: _, ...userWithoutPassword } = newUser;

  res.status(201).json({
    success: true,
    message: 'User registered successfully',
    data: {
      user: userWithoutPassword,
      accessToken,
      refreshToken
    }
  });
});

/**
 * @route POST /api/auth/login
 * @desc Login user
 */
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;

  // Validation
  if (!email || !password) {
    return res.status(400).json({
      success: false,
      error: 'Email and password are required'
    });
  }

  // Find user
  const user = users.find(u => u.email === email);
  if (!user) {
    return res.status(401).json({
      success: false,
      error: 'Invalid credentials'
    });
  }

  // Verify password
  const isPasswordValid = await AuthService.comparePassword(password, user.password);
  if (!isPasswordValid) {
    return res.status(401).json({
      success: false,
      error: 'Invalid credentials'
    });
  }

  // Generate tokens
  const accessToken = await AuthService.generateToken({
    userId: user.id,
    email: user.email,
    role: user.role
  });

  const refreshToken = await AuthService.generateRefreshToken({
    userId: user.id,
    email: user.email
  });

  // Remove password from response
  const { password: _, ...userWithoutPassword } = user;

  res.json({
    success: true,
    message: 'Login successful',
    data: {
      user: userWithoutPassword,
      accessToken,
      refreshToken
    }
  });
});

/**
 * @route POST /api/auth/refresh
 * @desc Refresh access token
 */
app.post('/api/auth/refresh', async (req, res) => {
  const { refreshToken } = req.body;

  if (!refreshToken) {
    return res.status(400).json({
      success: false,
      error: 'Refresh token is required'
    });
  }

  try {
    const decoded = await AuthService.verifyToken(refreshToken);
    
    if (decoded.type !== 'refresh') {
      throw new Error('Invalid token type');
    }

    // Find user
    const user = users.find(u => u.id === decoded.userId);
    if (!user) {
      throw new Error('User not found');
    }

    // Generate new access token
    const newAccessToken = await AuthService.generateToken({
      userId: user.id,
      email: user.email,
      role: user.role
    });

    res.json({
      success: true,
      data: {
        accessToken: newAccessToken
      }
    });
  } catch (error) {
    return res.status(401).json({
      success: false,
      error: error.message
    });
  }
});

/**
 * @route GET /api/auth/profile
 * @desc Get current user profile (protected)
 */
app.get('/api/auth/profile', authenticate, (req, res) => {
  res.json({
    success: true,
    data: {
      user: req.user
    }
  });
});

/**
 * @route GET /api/admin/dashboard
 * @desc Admin dashboard (protected & authorized)
 */
app.get('/api/admin/dashboard', authenticate, authorize('admin'), (req, res) => {
  res.json({
    success: true,
    message: 'Welcome to admin dashboard',
    data: {
      user: req.user,
      stats: {
        totalUsers: users.length,
        activeUsers: users.length,
        adminCount: users.filter(u => u.role === 'admin').length
      }
    }
  });
});

/**
 * @route POST /api/auth/logout
 * @desc Logout user (invalidate token - client-side)
 */
app.post('/api/auth/logout', authenticate, (req, res) => {
  res.json({
    success: true,
    message: 'Logged out successfully'
  });
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({
    success: false,
    error: 'Internal server error'
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: 'Endpoint not found'
  });
});

module.exports = app;