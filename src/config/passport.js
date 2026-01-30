const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const JwtStrategy = require('passport-jwt').Strategy;
const ExtractJwt = require('passport-jwt').ExtractJwt;
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const FacebookStrategy = require('passport-facebook').Strategy;
const User = require('../models/User');

// Extract JWT from cookie or Authorization header
const cookieExtractor = (req) => {
  let token = null;
  if (req && req.cookies) {
    token = req.cookies['accessToken'];
  }
  return token;
};

const jwtFromRequest = (req) => {
  // First try to extract from cookie
  let token = cookieExtractor(req);
  // If not in cookie, try Authorization header
  if (!token) {
    token = ExtractJwt.fromAuthHeaderAsBearerToken()(req);
  }
  return token;
};

module.exports = (passport) => {
  // ==========================================
  // LOCAL STRATEGY (Email/Password)
  // ==========================================
  passport.use(
    new LocalStrategy(
      {
        usernameField: 'email',
        passwordField: 'password',
      },
      async (email, password, done) => {
        try {
          // Find user by email
          const user = await User.findOne({ email: email.toLowerCase() });

          if (!user) {
            return done(null, false, { message: 'Invalid email or password' });
          }

          // Check if user registered with OAuth only
          if (!user.password) {
            return done(null, false, {
              message: 'This account uses social login. Please sign in with Google or Facebook.',
            });
          }

          // Verify password
          const isMatch = await user.comparePassword(password);

          if (!isMatch) {
            return done(null, false, { message: 'Invalid email or password' });
          }

          // Check if account is active
          if (!user.isActive) {
            return done(null, false, { message: 'Account is deactivated' });
          }

          return done(null, user);
        } catch (error) {
          return done(error);
        }
      }
    )
  );

  // ==========================================
  // JWT STRATEGY
  // ==========================================
  const jwtOptions = {
    jwtFromRequest: jwtFromRequest,
    secretOrKey: process.env.JWT_ACCESS_SECRET,
  };

  passport.use(
    new JwtStrategy(jwtOptions, async (payload, done) => {
      try {
        const user = await User.findById(payload.sub);

        if (!user) {
          return done(null, false);
        }

        if (!user.isActive) {
          return done(null, false);
        }

        return done(null, user);
      } catch (error) {
        return done(error, false);
      }
    })
  );

  // ==========================================
  // GOOGLE OAUTH STRATEGY
  // ==========================================
  if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
    passport.use(
      new GoogleStrategy(
        {
          clientID: process.env.GOOGLE_CLIENT_ID,
          clientSecret: process.env.GOOGLE_CLIENT_SECRET,
          callbackURL: process.env.GOOGLE_CALLBACK_URL,
          scope: ['profile', 'email'],
        },
        async (accessToken, refreshToken, profile, done) => {
          try {
            // Check if user exists with this Google ID
            let user = await User.findOne({ 'providers.google.id': profile.id });

            if (user) {
              // Update last login
              user.lastLogin = new Date();
              await user.save();
              return done(null, user);
            }

            // Check if user exists with same email
            const email = profile.emails[0].value;
            user = await User.findOne({ email: email.toLowerCase() });

            if (user) {
              // Link Google account to existing user
              user.providers.google = {
                id: profile.id,
                email: email,
                name: profile.displayName,
                avatar: profile.photos[0]?.value,
              };
              user.isEmailVerified = true;
              user.lastLogin = new Date();
              await user.save();
              return done(null, user);
            }

            // Create new user
            user = await User.create({
              email: email.toLowerCase(),
              firstName: profile.name.givenName,
              lastName: profile.name.familyName,
              avatar: profile.photos[0]?.value,
              isEmailVerified: true,
              providers: {
                google: {
                  id: profile.id,
                  email: email,
                  name: profile.displayName,
                  avatar: profile.photos[0]?.value,
                },
              },
            });

            return done(null, user);
          } catch (error) {
            return done(error);
          }
        }
      )
    );
  }

  // ==========================================
  // FACEBOOK OAUTH STRATEGY
  // ==========================================
  if (process.env.FACEBOOK_APP_ID && process.env.FACEBOOK_APP_SECRET) {
    passport.use(
      new FacebookStrategy(
        {
          clientID: process.env.FACEBOOK_APP_ID,
          clientSecret: process.env.FACEBOOK_APP_SECRET,
          callbackURL: process.env.FACEBOOK_CALLBACK_URL,
          profileFields: ['id', 'emails', 'name', 'picture.type(large)'],
        },
        async (accessToken, refreshToken, profile, done) => {
          try {
            // Check if user exists with this Facebook ID
            let user = await User.findOne({ 'providers.facebook.id': profile.id });

            if (user) {
              user.lastLogin = new Date();
              await user.save();
              return done(null, user);
            }

            // Check if user exists with same email
            const email = profile.emails?.[0]?.value;
            
            if (email) {
              user = await User.findOne({ email: email.toLowerCase() });

              if (user) {
                // Link Facebook account to existing user
                user.providers.facebook = {
                  id: profile.id,
                  email: email,
                  name: `${profile.name.givenName} ${profile.name.familyName}`,
                  avatar: profile.photos?.[0]?.value,
                };
                user.isEmailVerified = true;
                user.lastLogin = new Date();
                await user.save();
                return done(null, user);
              }
            }

            // Create new user
            user = await User.create({
              email: email?.toLowerCase() || `${profile.id}@facebook.placeholder`,
              firstName: profile.name.givenName,
              lastName: profile.name.familyName,
              avatar: profile.photos?.[0]?.value,
              isEmailVerified: !!email,
              providers: {
                facebook: {
                  id: profile.id,
                  email: email,
                  name: `${profile.name.givenName} ${profile.name.familyName}`,
                  avatar: profile.photos?.[0]?.value,
                },
              },
            });

            return done(null, user);
          } catch (error) {
            return done(error);
          }
        }
      )
    );
  }

  // Serialize user for session (not used with JWT, but required)
  passport.serializeUser((user, done) => {
    done(null, user.id);
  });

  passport.deserializeUser(async (id, done) => {
    try {
      const user = await User.findById(id);
      done(null, user);
    } catch (error) {
      done(error);
    }
  });
};
