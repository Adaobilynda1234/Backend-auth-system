const jwt = require('jsonwebtoken');
const crypto = require('crypto');

/**
 * Generate Access Token
 * Short-lived token for API authentication
 */
const generateAccessToken = (user) => {
  const payload = {
    sub: user._id,
    email: user.email,
    role: user.role,
    type: 'access',
  };

  return jwt.sign(payload, process.env.JWT_ACCESS_SECRET, {
    expiresIn: process.env.JWT_ACCESS_EXPIRES_IN || '15m',
    issuer: 'auth-system',
    audience: 'auth-system-users',
  });
};

/**
 * Generate Refresh Token
 * Long-lived token for getting new access tokens
 */
const generateRefreshToken = (user) => {
  const payload = {
    sub: user._id,
    type: 'refresh',
    // Add random jti to make each refresh token unique
    jti: crypto.randomBytes(16).toString('hex'),
  };

  return jwt.sign(payload, process.env.JWT_REFRESH_SECRET, {
    expiresIn: process.env.JWT_REFRESH_EXPIRES_IN || '7d',
    issuer: 'auth-system',
    audience: 'auth-system-users',
  });
};

/**
 * Generate both tokens
 */
const generateTokens = (user) => {
  return {
    accessToken: generateAccessToken(user),
    refreshToken: generateRefreshToken(user),
  };
};

/**
 * Verify Access Token
 */
const verifyAccessToken = (token) => {
  try {
    return jwt.verify(token, process.env.JWT_ACCESS_SECRET, {
      issuer: 'auth-system',
      audience: 'auth-system-users',
    });
  } catch (error) {
    throw error;
  }
};

/**
 * Verify Refresh Token
 */
const verifyRefreshToken = (token) => {
  try {
    return jwt.verify(token, process.env.JWT_REFRESH_SECRET, {
      issuer: 'auth-system',
      audience: 'auth-system-users',
    });
  } catch (error) {
    throw error;
  }
};

/**
 * Decode token without verification (for debugging)
 */
const decodeToken = (token) => {
  return jwt.decode(token, { complete: true });
};

/**
 * Generate password reset token
 */
const generatePasswordResetToken = () => {
  const resetToken = crypto.randomBytes(32).toString('hex');
  const hashedToken = crypto.createHash('sha256').update(resetToken).digest('hex');

  return {
    resetToken, // Send this to user
    hashedToken, // Store this in database
    expires: Date.now() + 60 * 60 * 1000, // 1 hour
  };
};

/**
 * Generate email verification token
 */
const generateEmailVerificationToken = () => {
  const verificationToken = crypto.randomBytes(32).toString('hex');
  const hashedToken = crypto.createHash('sha256').update(verificationToken).digest('hex');

  return {
    verificationToken, // Send this to user
    hashedToken, // Store this in database
    expires: Date.now() + 24 * 60 * 60 * 1000, // 24 hours
  };
};

/**
 * Hash a token for storage
 */
const hashToken = (token) => {
  return crypto.createHash('sha256').update(token).digest('hex');
};

/**
 * Get token expiration time
 */
const getTokenExpiration = (token) => {
  const decoded = jwt.decode(token);
  if (decoded && decoded.exp) {
    return new Date(decoded.exp * 1000);
  }
  return null;
};

module.exports = {
  generateAccessToken,
  generateRefreshToken,
  generateTokens,
  verifyAccessToken,
  verifyRefreshToken,
  decodeToken,
  generatePasswordResetToken,
  generateEmailVerificationToken,
  hashToken,
  getTokenExpiration,
};
