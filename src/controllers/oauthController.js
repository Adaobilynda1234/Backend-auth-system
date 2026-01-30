const passport = require('passport');
const { generateTokens } = require('../utils/jwt');
const ApiResponse = require('../utils/apiResponse');
const { asyncHandler } = require('../middleware/errorHandler');
const { setAuthCookies } = require('./authController');

/**
 * Handle successful OAuth authentication
 */
const handleOAuthSuccess = async (req, res, user) => {
  try {
    // Generate tokens
    const tokens = generateTokens(user);

    // Store refresh token
    const device = req.headers['user-agent'] || 'unknown';
    await user.addRefreshToken(tokens.refreshToken, device);

    // Set cookies
    setAuthCookies(res, tokens.accessToken, tokens.refreshToken);

    // Redirect to client with success
    const clientUrl = process.env.CLIENT_URL || 'http://localhost:3000';
    
    // Option 1: Redirect with tokens in URL (less secure, but works for SPAs)
    // res.redirect(`${clientUrl}/auth/callback?accessToken=${tokens.accessToken}`);
    
    // Option 2: Redirect to success page (tokens in cookies)
    res.redirect(`${clientUrl}/auth/success`);
  } catch (error) {
    console.error('OAuth success handler error:', error);
    const clientUrl = process.env.CLIENT_URL || 'http://localhost:3000';
    res.redirect(`${clientUrl}/auth/error?message=Authentication failed`);
  }
};

/**
 * Handle OAuth error
 */
const handleOAuthError = (res, error, provider) => {
  console.error(`${provider} OAuth error:`, error);
  const clientUrl = process.env.CLIENT_URL || 'http://localhost:3000';
  res.redirect(`${clientUrl}/auth/error?message=${encodeURIComponent(error.message || 'Authentication failed')}`);
};

// ==========================================
// GOOGLE OAUTH
// ==========================================

/**
 * @desc    Initiate Google OAuth
 * @route   GET /api/auth/google
 * @access  Public
 */
const googleAuth = passport.authenticate('google', {
  scope: ['profile', 'email'],
  session: false,
});

/**
 * @desc    Google OAuth callback
 * @route   GET /api/auth/google/callback
 * @access  Public
 */
const googleCallback = (req, res, next) => {
  passport.authenticate('google', { session: false }, async (err, user, info) => {
    if (err) {
      return handleOAuthError(res, err, 'Google');
    }

    if (!user) {
      return handleOAuthError(res, new Error(info?.message || 'Authentication failed'), 'Google');
    }

    await handleOAuthSuccess(req, res, user);
  })(req, res, next);
};

// ==========================================
// FACEBOOK OAUTH
// ==========================================

/**
 * @desc    Initiate Facebook OAuth
 * @route   GET /api/auth/facebook
 * @access  Public
 */
const facebookAuth = passport.authenticate('facebook', {
  scope: ['email', 'public_profile'],
  session: false,
});

/**
 * @desc    Facebook OAuth callback
 * @route   GET /api/auth/facebook/callback
 * @access  Public
 */
const facebookCallback = (req, res, next) => {
  passport.authenticate('facebook', { session: false }, async (err, user, info) => {
    if (err) {
      return handleOAuthError(res, err, 'Facebook');
    }

    if (!user) {
      return handleOAuthError(res, new Error(info?.message || 'Authentication failed'), 'Facebook');
    }

    await handleOAuthSuccess(req, res, user);
  })(req, res, next);
};

// ==========================================
// PROVIDER MANAGEMENT
// ==========================================

/**
 * @desc    Link OAuth provider to existing account
 * @route   POST /api/auth/link/:provider
 * @access  Private
 */
const linkProvider = asyncHandler(async (req, res) => {
  const { provider } = req.params;
  const { providerId, providerData } = req.body;

  const validProviders = ['google', 'facebook'];
  
  if (!validProviders.includes(provider)) {
    return ApiResponse.badRequest(res, 'Invalid provider');
  }

  // Check if provider is already linked
  if (req.user.hasProvider(provider)) {
    return ApiResponse.conflict(res, `${provider} account is already linked`);
  }

  // Update user with provider data
  req.user.providers[provider] = {
    id: providerId,
    ...providerData,
  };

  await req.user.save();

  return ApiResponse.success(
    res,
    { user: req.user.toJSON() },
    `${provider} account linked successfully`
  );
});

/**
 * @desc    Unlink OAuth provider from account
 * @route   DELETE /api/auth/unlink/:provider
 * @access  Private
 */
const unlinkProvider = asyncHandler(async (req, res) => {
  const { provider } = req.params;

  const validProviders = ['google', 'facebook'];
  
  if (!validProviders.includes(provider)) {
    return ApiResponse.badRequest(res, 'Invalid provider');
  }

  // Check if provider is linked
  if (!req.user.hasProvider(provider)) {
    return ApiResponse.badRequest(res, `${provider} account is not linked`);
  }

  // Ensure user has another login method
  const hasPassword = !!req.user.password;
  const otherProviders = validProviders.filter(
    (p) => p !== provider && req.user.hasProvider(p)
  );

  if (!hasPassword && otherProviders.length === 0) {
    return ApiResponse.badRequest(
      res,
      'Cannot unlink the only login method. Please set a password first.'
    );
  }

  // Remove provider
  req.user.providers[provider] = undefined;
  await req.user.save();

  return ApiResponse.success(
    res,
    { user: req.user.toJSON() },
    `${provider} account unlinked successfully`
  );
});

/**
 * @desc    Get linked providers
 * @route   GET /api/auth/providers
 * @access  Private
 */
const getLinkedProviders = asyncHandler(async (req, res) => {
  const providers = {
    local: !!req.user.password,
    google: req.user.hasProvider('google'),
    facebook: req.user.hasProvider('facebook'),
  };

  return ApiResponse.success(res, { providers });
});

module.exports = {
  googleAuth,
  googleCallback,
  facebookAuth,
  facebookCallback,
  linkProvider,
  unlinkProvider,
  getLinkedProviders,
};
