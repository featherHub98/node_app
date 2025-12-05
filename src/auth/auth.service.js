const bcrypt = require('bcryptjs');
const { SignJWT, jwtVerify } = require('jose');
const { JWT_CONFIG, SALT_ROUNDS } = require('../config/constants');

const secret = new TextEncoder().encode(JWT_CONFIG.SECRET);

class AuthService {
  /**
   * Hash a password
   * @param {string} password - Plain text password
   * @returns {Promise<string>} Hashed password
   */
  static async hashPassword(password) {
    if (!password) throw new Error('Password is required');
    return await bcrypt.hash(password, SALT_ROUNDS);
  }

  /**
   * Compare password with hash
   * @param {string} password - Plain text password
   * @param {string} hashedPassword - Hashed password
   * @returns {Promise<boolean>} True if password matches
   */
  static async comparePassword(password, hashedPassword) {
    if (!password || !hashedPassword) {
      throw new Error('Both password and hash are required');
    }
    return await bcrypt.compare(password, hashedPassword);
  }

  /**
   * Generate JWT token
   * @param {Object} payload - Token payload
   * @param {string} payload.userId - User ID
   * @param {string} payload.email - User email
   * @param {string} payload.role - User role (optional)
   * @returns {Promise<string>} JWT token
   */
  static async generateToken(payload) {
    try {
      if (!payload.email) {
        throw new Error('Email is required for token generation');
      }

      const token = await new SignJWT({
        userId: payload.userId,
        email: payload.email,
        role: payload.role || 'user'
      })
        .setProtectedHeader({ alg: JWT_CONFIG.ALGORITHM })
        .setIssuedAt()
        .setExpirationTime(JWT_CONFIG.EXPIRES_IN)
        .setIssuer('auth-api')
        .setAudience('user')
        .sign(secret);

      return token;
    } catch (error) {
      console.error('Token generation error:', error.message);
      throw new Error('Failed to generate token');
    }
  }

  /**
   * Verify JWT token
   * @param {string} token - JWT token
   * @returns {Promise<Object>} Decoded token payload
   */
  static async verifyToken(token) {
    try {
      if (!token) {
        throw new Error('Token is required');
      }

      const { payload } = await jwtVerify(token, secret, {
        issuer: 'auth-api',
        audience: 'user'
      });

      return payload;
    } catch (error) {
      console.error('Token verification error:', error.message);
      
      if (error.code === 'ERR_JWT_EXPIRED') {
        throw new Error('Token has expired');
      }
      if (error.code === 'ERR_JWS_INVALID') {
        throw new Error('Invalid token signature');
      }
      
      throw new Error('Invalid or expired token');
    }
  }

  /**
   * Generate refresh token
   * @param {Object} payload - Token payload
   * @returns {Promise<string>} Refresh token
   */
  static async generateRefreshToken(payload) {
    try {
      const refreshToken = await new SignJWT({
        userId: payload.userId,
        email: payload.email,
        type: 'refresh'
      })
        .setProtectedHeader({ alg: JWT_CONFIG.ALGORITHM })
        .setIssuedAt()
        .setExpirationTime('7d')
        .setIssuer('auth-api')
        .setAudience('user')
        .sign(secret);

      return refreshToken;
    } catch (error) {
      console.error('Refresh token generation error:', error.message);
      throw new Error('Failed to generate refresh token');
    }
  }
}

module.exports = AuthService;