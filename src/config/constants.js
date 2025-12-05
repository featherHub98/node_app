require('dotenv').config();

module.exports = {
  JWT_CONFIG: {
    SECRET: process.env.JWT_SECRET || 'your-secret-key-must-be-at-least-32-characters-long',
    EXPIRES_IN: process.env.JWT_EXPIRES_IN || '24h',
    ALGORITHM: 'HS256'
  },
  SALT_ROUNDS: 10
};