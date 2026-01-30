const express = require('express');
const router = express.Router();

// Controllers
const authController = require('../controllers/authController');
const oauthController = require('../controllers/oauthController');

// Middleware
const { authenticate } = require('../middleware/auth');
const {
  registerValidation,
  loginValidation,
  refreshTokenValidation,
  forgotPasswordValidation,
  resetPasswordValidation,
  changePasswordValidation,
  updateProfileValidation,
} = require('../middleware/validation');

// ==========================================
// PUBLIC ROUTES
// ==========================================

/**
 * @route   POST /api/auth/register
 * @desc    Register new user
 * @access  Public
 */
router.post('/register', registerValidation, authController.register);

/**
 * @route   POST /api/auth/login
 * @desc    Login user
 * @access  Public
 */
router.post('/login', loginValidation, authController.login);

/**
 * @route   POST /api/auth/refresh-token
 * @desc    Refresh access token
 * @access  Public
 */
router.post('/refresh-token', refreshTokenValidation, authController.refreshToken);

/**
 * @route   POST /api/auth/forgot-password
 * @desc    Request password reset
 * @access  Public
 */
router.post('/forgot-password', forgotPasswordValidation, authController.forgotPassword);

/**
 * @route   POST /api/auth/reset-password/:token
 * @desc    Reset password
 * @access  Public
 */
router.post('/reset-password/:token', resetPasswordValidation, authController.resetPassword);

/**
 * @route   GET /api/auth/verify-email/:token
 * @desc    Verify email
 * @access  Public
 */
router.get('/verify-email/:token', authController.verifyEmail);

// ==========================================
// OAUTH ROUTES
// ==========================================

/**
 * @route   GET /api/auth/google
 * @desc    Initiate Google OAuth
 * @access  Public
 */
router.get('/google', oauthController.googleAuth);

/**
 * @route   GET /api/auth/google/callback
 * @desc    Google OAuth callback
 * @access  Public
 */
router.get('/google/callback', oauthController.googleCallback);

/**
 * @route   GET /api/auth/facebook
 * @desc    Initiate Facebook OAuth
 * @access  Public
 */
router.get('/facebook', oauthController.facebookAuth);

/**
 * @route   GET /api/auth/facebook/callback
 * @desc    Facebook OAuth callback
 * @access  Public
 */
router.get('/facebook/callback', oauthController.facebookCallback);

// ==========================================
// PROTECTED ROUTES (Require Authentication)
// ==========================================

// Apply authentication middleware to all routes below
router.use(authenticate);

/**
 * @route   GET /api/auth/me
 * @desc    Get current user
 * @access  Private
 */
router.get('/me', authController.getMe);

/**
 * @route   POST /api/auth/logout
 * @desc    Logout user
 * @access  Private
 */
router.post('/logout', authController.logout);

/**
 * @route   POST /api/auth/logout-all
 * @desc    Logout from all devices
 * @access  Private
 */
router.post('/logout-all', authController.logoutAll);

/**
 * @route   PUT /api/auth/change-password
 * @desc    Change password
 * @access  Private
 */
router.put('/change-password', changePasswordValidation, authController.changePassword);

/**
 * @route   POST /api/auth/resend-verification
 * @desc    Resend verification email
 * @access  Private
 */
router.post('/resend-verification', authController.resendVerification);

/**
 * @route   PUT /api/auth/profile
 * @desc    Update profile
 * @access  Private
 */
router.put('/profile', updateProfileValidation, authController.updateProfile);

/**
 * @route   DELETE /api/auth/account
 * @desc    Deactivate account
 * @access  Private
 */
router.delete('/account', authController.deactivateAccount);

/**
 * @route   GET /api/auth/sessions
 * @desc    Get active sessions
 * @access  Private
 */
router.get('/sessions', authController.getSessions);

/**
 * @route   GET /api/auth/providers
 * @desc    Get linked OAuth providers
 * @access  Private
 */
router.get('/providers', oauthController.getLinkedProviders);

/**
 * @route   POST /api/auth/link/:provider
 * @desc    Link OAuth provider
 * @access  Private
 */
router.post('/link/:provider', oauthController.linkProvider);

/**
 * @route   DELETE /api/auth/unlink/:provider
 * @desc    Unlink OAuth provider
 * @access  Private
 */
router.delete('/unlink/:provider', oauthController.unlinkProvider);

module.exports = router;
