const passport = require('passport');
const ApiResponse = require('../utils/apiResponse');
const { verifyAccessToken } = require('../utils/jwt');
const User = require('../models/User');

/**
 * JWT Authentication Middleware
 * Verifies JWT token and attaches user to request
 */
const authenticate = (req, res, next) => {
  passport.authenticate('jwt', { session: false }, (err, user, info) => {
    if (err) {
      return ApiResponse.serverError(res, 'Authentication error');
    }

    if (!user) {
      let message = 'Unauthorized';
      
      if (info) {
        if (info.name === 'TokenExpiredError') {
          message = 'Token has expired';
        } else if (info.name === 'JsonWebTokenError') {
          message = 'Invalid token';
        } else if (info.message) {
          message = info.message;
        }
      }
      
      return ApiResponse.unauthorized(res, message);
    }

    req.user = user;
    next();
  })(req, res, next);
};

/**
 * Optional Authentication
 * Attaches user if token is valid, but doesn't require it
 */
const optionalAuth = (req, res, next) => {
  passport.authenticate('jwt', { session: false }, (err, user) => {
    if (user) {
      req.user = user;
    }
    next();
  })(req, res, next);
};

/**
 * Role-based Authorization Middleware
 * Restricts access to specific roles
 */
const authorize = (...allowedRoles) => {
  return (req, res, next) => {
    if (!req.user) {
      return ApiResponse.unauthorized(res, 'Authentication required');
    }

    if (!allowedRoles.includes(req.user.role)) {
      return ApiResponse.forbidden(res, 'You do not have permission to perform this action');
    }

    next();
  };
};

/**
 * Check if user is verified
 */
const requireVerified = (req, res, next) => {
  if (!req.user) {
    return ApiResponse.unauthorized(res, 'Authentication required');
  }

  if (!req.user.isEmailVerified) {
    return ApiResponse.forbidden(res, 'Please verify your email to access this resource');
  }

  next();
};

/**
 * Check if user is active
 */
const requireActive = (req, res, next) => {
  if (!req.user) {
    return ApiResponse.unauthorized(res, 'Authentication required');
  }

  if (!req.user.isActive) {
    return ApiResponse.forbidden(res, 'Your account has been deactivated');
  }

  next();
};

/**
 * Verify access token manually (for specific use cases)
 */
const verifyToken = async (req, res, next) => {
  try {
    let token = null;

    // Extract from cookie
    if (req.cookies && req.cookies.accessToken) {
      token = req.cookies.accessToken;
    }

    // Extract from Authorization header
    if (!token && req.headers.authorization) {
      const parts = req.headers.authorization.split(' ');
      if (parts.length === 2 && parts[0] === 'Bearer') {
        token = parts[1];
      }
    }

    if (!token) {
      return ApiResponse.unauthorized(res, 'No token provided');
    }

    const decoded = verifyAccessToken(token);
    const user = await User.findById(decoded.sub);

    if (!user) {
      return ApiResponse.unauthorized(res, 'User not found');
    }

    if (!user.isActive) {
      return ApiResponse.forbidden(res, 'Account is deactivated');
    }

    req.user = user;
    req.token = token;
    next();
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      return ApiResponse.unauthorized(res, 'Token has expired');
    }
    if (error.name === 'JsonWebTokenError') {
      return ApiResponse.unauthorized(res, 'Invalid token');
    }
    return ApiResponse.serverError(res, 'Token verification failed');
  }
};

/**
 * Check ownership or admin
 * Used for routes where user can only access their own resources
 */
const ownerOrAdmin = (paramName = 'userId') => {
  return (req, res, next) => {
    if (!req.user) {
      return ApiResponse.unauthorized(res, 'Authentication required');
    }

    const resourceUserId = req.params[paramName];
    const isOwner = req.user._id.toString() === resourceUserId;
    const isAdmin = req.user.role === 'admin';

    if (!isOwner && !isAdmin) {
      return ApiResponse.forbidden(res, 'You can only access your own resources');
    }

    next();
  };
};

module.exports = {
  authenticate,
  optionalAuth,
  authorize,
  requireVerified,
  requireActive,
  verifyToken,
  ownerOrAdmin,
};
