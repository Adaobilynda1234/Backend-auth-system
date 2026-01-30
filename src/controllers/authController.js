const passport = require('passport');
const User = require('../models/User');
const ApiResponse = require('../utils/apiResponse');
const {
  generateTokens,
  verifyRefreshToken,
  generatePasswordResetToken,
  generateEmailVerificationToken,
  hashToken,
} = require('../utils/jwt');
const { asyncHandler, AppError } = require('../middleware/errorHandler');

/**
 * Cookie options for tokens
 */
const getCookieOptions = (maxAge) => ({
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: process.env.NODE_ENV === 'production' ? 'strict' : 'lax',
  maxAge,
});

/**
 * Set authentication cookies
 */
const setAuthCookies = (res, accessToken, refreshToken) => {
  // Access token cookie (15 minutes)
  res.cookie('accessToken', accessToken, getCookieOptions(15 * 60 * 1000));

  // Refresh token cookie (7 days)
  res.cookie('refreshToken', refreshToken, getCookieOptions(7 * 24 * 60 * 60 * 1000));
};

/**
 * Clear authentication cookies
 */
const clearAuthCookies = (res) => {
  res.clearCookie('accessToken');
  res.clearCookie('refreshToken');
};

/**
 * @desc    Register new user
 * @route   POST /api/auth/register
 * @access  Public
 */
const register = asyncHandler(async (req, res) => {
  const { email, password, firstName, lastName } = req.body;

  // Check if user already exists
  const existingUser = await User.findOne({ email: email.toLowerCase() });

  if (existingUser) {
    return ApiResponse.conflict(res, 'An account with this email already exists');
  }

  // Create new user
  const user = await User.create({
    email: email.toLowerCase(),
    password,
    firstName,
    lastName,
  });

  // Generate email verification token
  const { verificationToken, hashedToken, expires } = generateEmailVerificationToken();

  user.emailVerificationToken = hashedToken;
  user.emailVerificationExpires = expires;
  await user.save();

  // Generate tokens
  const tokens = generateTokens(user);

  // Store refresh token
  const device = req.headers['user-agent'] || 'unknown';
  await user.addRefreshToken(tokens.refreshToken, device);

  // Set cookies
  setAuthCookies(res, tokens.accessToken, tokens.refreshToken);

  // In production, send verification email here
  // await sendVerificationEmail(user.email, verificationToken);

  return ApiResponse.created(
    res,
    {
      user: user.toJSON(),
      tokens: {
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken,
      },
      // Only include in development
      ...(process.env.NODE_ENV === 'development' && {
        emailVerificationToken: verificationToken,
      }),
    },
    'Registration successful. Please verify your email.'
  );
});

/**
 * @desc    Login user
 * @route   POST /api/auth/login
 * @access  Public
 */
const login = asyncHandler(async (req, res, next) => {
  passport.authenticate('local', { session: false }, async (err, user, info) => {
    try {
      if (err) {
        return ApiResponse.serverError(res, 'Authentication error');
      }

      if (!user) {
        // Increment failed login attempts if user exists
        const existingUser = await User.findOne({ email: req.body.email?.toLowerCase() });
        if (existingUser && existingUser.password) {
          await existingUser.incrementLoginAttempts();

          // Check if account is now locked
          if (existingUser.failedLoginAttempts + 1 >= 5) {
            return ApiResponse.error(
              res,
              'Account locked due to too many failed attempts. Try again in 2 hours.',
              423
            );
          }
        }

        return ApiResponse.unauthorized(res, info?.message || 'Invalid credentials');
      }

      // Check if account is locked
      if (user.isLocked) {
        return ApiResponse.error(
          res,
          'Account is temporarily locked. Try again later.',
          423
        );
      }

      // Reset failed login attempts
      await user.resetLoginAttempts();

      // Update last login
      user.lastLogin = new Date();
      await user.save();

      // Generate tokens
      const tokens = generateTokens(user);

      // Store refresh token
      const device = req.headers['user-agent'] || 'unknown';
      await user.addRefreshToken(tokens.refreshToken, device);

      // Set cookies
      setAuthCookies(res, tokens.accessToken, tokens.refreshToken);

      return ApiResponse.success(res, {
        user: user.toJSON(),
        tokens: {
          accessToken: tokens.accessToken,
          refreshToken: tokens.refreshToken,
        },
      }, 'Login successful');
    } catch (error) {
      return ApiResponse.serverError(res, 'Login failed');
    }
  })(req, res, next);
});

/**
 * @desc    Refresh access token
 * @route   POST /api/auth/refresh-token
 * @access  Public
 */
const refreshToken = asyncHandler(async (req, res) => {
  // Get refresh token from cookie or body
  const token = req.cookies?.refreshToken || req.body.refreshToken;

  if (!token) {
    return ApiResponse.unauthorized(res, 'Refresh token required');
  }

  try {
    // Verify refresh token
    const decoded = verifyRefreshToken(token);

    // Find user
    const user = await User.findById(decoded.sub);

    if (!user) {
      clearAuthCookies(res);
      return ApiResponse.unauthorized(res, 'User not found');
    }

    // Check if refresh token exists in user's tokens
    const tokenExists = user.refreshTokens.some((t) => t.token === token);

    if (!tokenExists) {
      // Possible token reuse - clear all tokens for security
      await user.removeAllRefreshTokens();
      clearAuthCookies(res);
      return ApiResponse.unauthorized(res, 'Invalid refresh token. Please login again.');
    }

    // Remove old refresh token
    await user.removeRefreshToken(token);

    // Generate new tokens
    const tokens = generateTokens(user);

    // Store new refresh token
    const device = req.headers['user-agent'] || 'unknown';
    await user.addRefreshToken(tokens.refreshToken, device);

    // Set cookies
    setAuthCookies(res, tokens.accessToken, tokens.refreshToken);

    return ApiResponse.success(res, {
      tokens: {
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken,
      },
    }, 'Token refreshed successfully');
  } catch (error) {
    clearAuthCookies(res);

    if (error.name === 'TokenExpiredError') {
      return ApiResponse.unauthorized(res, 'Refresh token expired. Please login again.');
    }

    return ApiResponse.unauthorized(res, 'Invalid refresh token');
  }
});

/**
 * @desc    Logout user
 * @route   POST /api/auth/logout
 * @access  Private
 */
const logout = asyncHandler(async (req, res) => {
  const refreshTokenValue = req.cookies?.refreshToken || req.body.refreshToken;

  if (refreshTokenValue && req.user) {
    await req.user.removeRefreshToken(refreshTokenValue);
  }

  clearAuthCookies(res);

  return ApiResponse.success(res, null, 'Logged out successfully');
});

/**
 * @desc    Logout from all devices
 * @route   POST /api/auth/logout-all
 * @access  Private
 */
const logoutAll = asyncHandler(async (req, res) => {
  await req.user.removeAllRefreshTokens();
  clearAuthCookies(res);

  return ApiResponse.success(res, null, 'Logged out from all devices');
});

/**
 * @desc    Get current user
 * @route   GET /api/auth/me
 * @access  Private
 */
const getMe = asyncHandler(async (req, res) => {
  return ApiResponse.success(res, { user: req.user.toJSON() });
});

/**
 * @desc    Forgot password - send reset email
 * @route   POST /api/auth/forgot-password
 * @access  Public
 */
const forgotPassword = asyncHandler(async (req, res) => {
  const { email } = req.body;

  const user = await User.findOne({ email: email.toLowerCase() });

  // Don't reveal if user exists
  if (!user) {
    return ApiResponse.success(
      res,
      null,
      'If an account with that email exists, a password reset link has been sent.'
    );
  }

  // Check if user has password (OAuth-only users can't reset password)
  if (!user.password && (user.hasProvider('google') || user.hasProvider('facebook'))) {
    return ApiResponse.success(
      res,
      null,
      'If an account with that email exists, a password reset link has been sent.'
    );
  }

  // Generate reset token
  const { resetToken, hashedToken, expires } = generatePasswordResetToken();

  user.passwordResetToken = hashedToken;
  user.passwordResetExpires = expires;
  await user.save();

  // In production, send email here
  // await sendPasswordResetEmail(user.email, resetToken);

  return ApiResponse.success(
    res,
    {
      // Only include in development
      ...(process.env.NODE_ENV === 'development' && {
        resetToken,
        message: 'In production, this token would be sent via email',
      }),
    },
    'If an account with that email exists, a password reset link has been sent.'
  );
});

/**
 * @desc    Reset password
 * @route   POST /api/auth/reset-password/:token
 * @access  Public
 */
const resetPassword = asyncHandler(async (req, res) => {
  const { token } = req.params;
  const { password } = req.body;

  // Hash the token to compare with stored hash
  const hashedToken = hashToken(token);

  // Find user with valid reset token
  const user = await User.findOne({
    passwordResetToken: hashedToken,
    passwordResetExpires: { $gt: Date.now() },
  }).select('+password');

  if (!user) {
    return ApiResponse.badRequest(res, 'Invalid or expired reset token');
  }

  // Update password
  user.password = password;
  user.passwordResetToken = undefined;
  user.passwordResetExpires = undefined;

  // Invalidate all refresh tokens for security
  user.refreshTokens = [];

  await user.save();

  clearAuthCookies(res);

  return ApiResponse.success(
    res,
    null,
    'Password reset successful. Please login with your new password.'
  );
});

/**
 * @desc    Change password (while logged in)
 * @route   PUT /api/auth/change-password
 * @access  Private
 */
const changePassword = asyncHandler(async (req, res) => {
  const { currentPassword, newPassword } = req.body;

  // Get user with password
  const user = await User.findById(req.user._id).select('+password');

  // Check if user has password (OAuth users)
  if (!user.password) {
    return ApiResponse.badRequest(
      res,
      'Cannot change password for accounts using social login'
    );
  }

  // Verify current password
  const isMatch = await user.comparePassword(currentPassword);

  if (!isMatch) {
    return ApiResponse.badRequest(res, 'Current password is incorrect');
  }

  // Update password
  user.password = newPassword;

  // Invalidate all refresh tokens except current
  const currentRefreshToken = req.cookies?.refreshToken;
  if (currentRefreshToken) {
    user.refreshTokens = user.refreshTokens.filter(
      (t) => t.token === currentRefreshToken
    );
  } else {
    user.refreshTokens = [];
  }

  await user.save();

  return ApiResponse.success(res, null, 'Password changed successfully');
});

/**
 * @desc    Verify email
 * @route   GET /api/auth/verify-email/:token
 * @access  Public
 */
const verifyEmail = asyncHandler(async (req, res) => {
  const { token } = req.params;

  const hashedToken = hashToken(token);

  const user = await User.findOne({
    emailVerificationToken: hashedToken,
    emailVerificationExpires: { $gt: Date.now() },
  });

  if (!user) {
    return ApiResponse.badRequest(res, 'Invalid or expired verification token');
  }

  user.isEmailVerified = true;
  user.emailVerificationToken = undefined;
  user.emailVerificationExpires = undefined;
  await user.save();

  return ApiResponse.success(res, null, 'Email verified successfully');
});

/**
 * @desc    Resend verification email
 * @route   POST /api/auth/resend-verification
 * @access  Private
 */
const resendVerification = asyncHandler(async (req, res) => {
  if (req.user.isEmailVerified) {
    return ApiResponse.badRequest(res, 'Email is already verified');
  }

  const { verificationToken, hashedToken, expires } = generateEmailVerificationToken();

  req.user.emailVerificationToken = hashedToken;
  req.user.emailVerificationExpires = expires;
  await req.user.save();

  // In production, send email
  // await sendVerificationEmail(req.user.email, verificationToken);

  return ApiResponse.success(
    res,
    {
      // Only include in development
      ...(process.env.NODE_ENV === 'development' && {
        verificationToken,
      }),
    },
    'Verification email sent'
  );
});

/**
 * @desc    Update profile
 * @route   PUT /api/auth/profile
 * @access  Private
 */
const updateProfile = asyncHandler(async (req, res) => {
  const { firstName, lastName, avatar } = req.body;

  const updateFields = {};
  if (firstName) updateFields.firstName = firstName;
  if (lastName) updateFields.lastName = lastName;
  if (avatar) updateFields.avatar = avatar;

  const user = await User.findByIdAndUpdate(req.user._id, updateFields, {
    new: true,
    runValidators: true,
  });

  return ApiResponse.success(res, { user: user.toJSON() }, 'Profile updated successfully');
});

/**
 * @desc    Deactivate account
 * @route   DELETE /api/auth/account
 * @access  Private
 */
const deactivateAccount = asyncHandler(async (req, res) => {
  const user = await User.findById(req.user._id);

  user.isActive = false;
  user.refreshTokens = [];
  await user.save();

  clearAuthCookies(res);

  return ApiResponse.success(res, null, 'Account deactivated successfully');
});

/**
 * @desc    Get active sessions
 * @route   GET /api/auth/sessions
 * @access  Private
 */
const getSessions = asyncHandler(async (req, res) => {
  const user = await User.findById(req.user._id);

  const sessions = user.refreshTokens.map((token, index) => ({
    id: index + 1,
    device: token.device,
    createdAt: token.createdAt,
    isCurrent: token.token === req.cookies?.refreshToken,
  }));

  return ApiResponse.success(res, { sessions });
});

module.exports = {
  register,
  login,
  refreshToken,
  logout,
  logoutAll,
  getMe,
  forgotPassword,
  resetPassword,
  changePassword,
  verifyEmail,
  resendVerification,
  updateProfile,
  deactivateAccount,
  getSessions,
  setAuthCookies,
  clearAuthCookies,
};
