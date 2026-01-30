# Node.js Authentication System

A production-ready authentication system built with Node.js, Express, MongoDB, JWT, and Passport.js. Features email/password authentication, OAuth integration (Google, Facebook), and comprehensive security measures.

## Features

- **Local Authentication**: Email/password registration and login
- **OAuth Integration**: Google and Facebook social login
- **JWT Tokens**: Access and refresh token pattern for secure sessions
- **Multi-device Support**: Track and manage sessions across devices
- **Security Features**:
  - Password hashing with bcrypt (12 rounds)
  - Rate limiting on auth endpoints
  - Account lockout after failed attempts
  - HTTP-only cookies for tokens
  - Helmet security headers
- **Account Management**:
  - Email verification
  - Password reset
  - Profile updates
  - Account deactivation
- **Input Validation**: Comprehensive request validation with express-validator

## Tech Stack

- **Runtime**: Node.js
- **Framework**: Express.js
- **Database**: MongoDB with Mongoose ODM
- **Authentication**: Passport.js (Local, JWT, Google, Facebook strategies)
- **Security**: bcryptjs, helmet, express-rate-limit
- **Validation**: express-validator

## Project Structure

```
node-auth-system/
├── src/
│   ├── config/
│   │   ├── database.js        # MongoDB connection
│   │   └── passport.js        # Passport strategies config
│   ├── controllers/
│   │   ├── authController.js  # Auth logic (register, login, etc.)
│   │   └── oauthController.js # OAuth handlers
│   ├── middleware/
│   │   ├── auth.js            # Authentication middleware
│   │   ├── errorHandler.js    # Error handling
│   │   └── validation.js      # Request validation rules
│   ├── models/
│   │   └── User.js            # User schema
│   ├── routes/
│   │   ├── auth.js            # Auth routes
│   │   └── index.js           # Route aggregator
│   ├── utils/
│   │   ├── apiResponse.js     # Standardized responses
│   │   └── jwt.js             # Token utilities
│   └── server.js              # Application entry point
├── .env.example               # Environment variables template
├── package.json
└── README.md
```

## Quick Start

### Prerequisites

- Node.js 18+
- MongoDB (local or Atlas)
- Google OAuth credentials (optional)
- Facebook OAuth credentials (optional)

### Installation

1. **Clone and install dependencies**
   ```bash
   git clone <repository-url>
   cd node-auth-system
   npm install
   ```

2. **Configure environment variables**
   ```bash
   cp .env.example .env
   # Edit .env with your values
   ```

3. **Start the server**
   ```bash
   # Development
   npm run dev
   
   # Production
   npm start
   ```

4. **Server will run at** `http://localhost:5000`

## Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `NODE_ENV` | Environment (development/production) | Yes |
| `PORT` | Server port | No (default: 5000) |
| `MONGODB_URI` | MongoDB connection string | Yes |
| `JWT_ACCESS_SECRET` | Secret for access tokens | Yes |
| `JWT_REFRESH_SECRET` | Secret for refresh tokens | Yes |
| `JWT_ACCESS_EXPIRES_IN` | Access token expiry | No (default: 15m) |
| `JWT_REFRESH_EXPIRES_IN` | Refresh token expiry | No (default: 7d) |
| `CLIENT_URL` | Frontend URL for CORS/redirects | Yes |
| `GOOGLE_CLIENT_ID` | Google OAuth client ID | No |
| `GOOGLE_CLIENT_SECRET` | Google OAuth secret | No |
| `GOOGLE_CALLBACK_URL` | Google OAuth callback | No |
| `FACEBOOK_APP_ID` | Facebook OAuth app ID | No |
| `FACEBOOK_APP_SECRET` | Facebook OAuth secret | No |
| `FACEBOOK_CALLBACK_URL` | Facebook OAuth callback | No |
| `COOKIE_SECRET` | Secret for cookie signing | Yes |

---

# API Documentation

## Base URL

```
http://localhost:5000/api
```

## Response Format

All responses follow this structure:

```json
{
  "success": true|false,
  "message": "Description",
  "data": { ... },
  "timestamp": "2024-01-01T00:00:00.000Z"
}
```

## Authentication

Protected routes require a JWT token via:
- **Cookie**: `accessToken` (automatically set on login)
- **Header**: `Authorization: Bearer <token>`

---

## Endpoints

### Health Check

#### Check Server Status
```http
GET /api/health
```

**Response**
```json
{
  "success": true,
  "message": "Server is running",
  "timestamp": "2024-01-01T12:00:00.000Z",
  "environment": "development"
}
```

---

### Authentication

#### Register User
```http
POST /api/auth/register
```

**Request Body**
```json
{
  "email": "user@example.com",
  "password": "SecurePass123!",
  "confirmPassword": "SecurePass123!",
  "firstName": "John",
  "lastName": "Doe"
}
```

**Password Requirements**
- Minimum 8 characters
- At least one uppercase letter
- At least one lowercase letter
- At least one number
- At least one special character (@$!%*?&)

**Response** `201 Created`
```json
{
  "success": true,
  "message": "Registration successful. Please verify your email.",
  "data": {
    "user": {
      "_id": "507f1f77bcf86cd799439011",
      "email": "user@example.com",
      "firstName": "John",
      "lastName": "Doe",
      "role": "user",
      "isEmailVerified": false,
      "isActive": true,
      "createdAt": "2024-01-01T12:00:00.000Z"
    },
    "tokens": {
      "accessToken": "eyJhbGciOiJIUzI1NiIs...",
      "refreshToken": "eyJhbGciOiJIUzI1NiIs..."
    }
  }
}
```

**Error Responses**
| Status | Message |
|--------|---------|
| 409 | An account with this email already exists |
| 422 | Validation failed |

---

#### Login
```http
POST /api/auth/login
```

**Request Body**
```json
{
  "email": "user@example.com",
  "password": "SecurePass123!"
}
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Login successful",
  "data": {
    "user": { ... },
    "tokens": {
      "accessToken": "eyJhbGciOiJIUzI1NiIs...",
      "refreshToken": "eyJhbGciOiJIUzI1NiIs..."
    }
  }
}
```

**Error Responses**
| Status | Message |
|--------|---------|
| 401 | Invalid email or password |
| 423 | Account locked due to too many failed attempts |

---

#### Refresh Token
```http
POST /api/auth/refresh-token
```

**Request Body** (if not using cookies)
```json
{
  "refreshToken": "eyJhbGciOiJIUzI1NiIs..."
}
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Token refreshed successfully",
  "data": {
    "tokens": {
      "accessToken": "eyJhbGciOiJIUzI1NiIs...",
      "refreshToken": "eyJhbGciOiJIUzI1NiIs..."
    }
  }
}
```

---

#### Logout
```http
POST /api/auth/logout
Authorization: Bearer <accessToken>
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Logged out successfully",
  "data": null
}
```

---

#### Logout All Devices
```http
POST /api/auth/logout-all
Authorization: Bearer <accessToken>
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Logged out from all devices",
  "data": null
}
```

---

#### Get Current User
```http
GET /api/auth/me
Authorization: Bearer <accessToken>
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Success",
  "data": {
    "user": {
      "_id": "507f1f77bcf86cd799439011",
      "email": "user@example.com",
      "firstName": "John",
      "lastName": "Doe",
      "role": "user",
      "isEmailVerified": true,
      "isActive": true,
      "lastLogin": "2024-01-01T12:00:00.000Z",
      "providers": {
        "google": { "id": "...", "email": "..." }
      }
    }
  }
}
```

---

### Password Management

#### Forgot Password
```http
POST /api/auth/forgot-password
```

**Request Body**
```json
{
  "email": "user@example.com"
}
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "If an account with that email exists, a password reset link has been sent.",
  "data": null
}
```

---

#### Reset Password
```http
POST /api/auth/reset-password/:token
```

**Request Body**
```json
{
  "password": "NewSecurePass123!",
  "confirmPassword": "NewSecurePass123!"
}
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Password reset successful. Please login with your new password.",
  "data": null
}
```

---

#### Change Password (Authenticated)
```http
PUT /api/auth/change-password
Authorization: Bearer <accessToken>
```

**Request Body**
```json
{
  "currentPassword": "OldPassword123!",
  "newPassword": "NewPassword123!",
  "confirmNewPassword": "NewPassword123!"
}
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Password changed successfully",
  "data": null
}
```

---

### Email Verification

#### Verify Email
```http
GET /api/auth/verify-email/:token
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Email verified successfully",
  "data": null
}
```

---

#### Resend Verification Email
```http
POST /api/auth/resend-verification
Authorization: Bearer <accessToken>
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Verification email sent",
  "data": null
}
```

---

### Profile Management

#### Update Profile
```http
PUT /api/auth/profile
Authorization: Bearer <accessToken>
```

**Request Body**
```json
{
  "firstName": "Jane",
  "lastName": "Smith",
  "avatar": "https://example.com/avatar.jpg"
}
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Profile updated successfully",
  "data": {
    "user": { ... }
  }
}
```

---

#### Deactivate Account
```http
DELETE /api/auth/account
Authorization: Bearer <accessToken>
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Account deactivated successfully",
  "data": null
}
```

---

### Session Management

#### Get Active Sessions
```http
GET /api/auth/sessions
Authorization: Bearer <accessToken>
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Success",
  "data": {
    "sessions": [
      {
        "id": 1,
        "device": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)...",
        "createdAt": "2024-01-01T12:00:00.000Z",
        "isCurrent": true
      },
      {
        "id": 2,
        "device": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)...",
        "createdAt": "2024-01-01T10:00:00.000Z",
        "isCurrent": false
      }
    ]
  }
}
```

---

### OAuth Authentication

#### Google OAuth
```http
GET /api/auth/google
```
Redirects to Google login page.

#### Google Callback
```http
GET /api/auth/google/callback
```
Handles Google OAuth callback. Redirects to `CLIENT_URL/auth/success` on success.

---

#### Facebook OAuth
```http
GET /api/auth/facebook
```
Redirects to Facebook login page.

#### Facebook Callback
```http
GET /api/auth/facebook/callback
```
Handles Facebook OAuth callback. Redirects to `CLIENT_URL/auth/success` on success.

---

### OAuth Provider Management

#### Get Linked Providers
```http
GET /api/auth/providers
Authorization: Bearer <accessToken>
```

**Response** `200 OK`
```json
{
  "success": true,
  "message": "Success",
  "data": {
    "providers": {
      "local": true,
      "google": true,
      "facebook": false
    }
  }
}
```

---

#### Link OAuth Provider
```http
POST /api/auth/link/:provider
Authorization: Bearer <accessToken>
```

**URL Parameters**
- `provider`: `google` or `facebook`

**Response** `200 OK`
```json
{
  "success": true,
  "message": "google account linked successfully",
  "data": {
    "user": { ... }
  }
}
```

---

#### Unlink OAuth Provider
```http
DELETE /api/auth/unlink/:provider
Authorization: Bearer <accessToken>
```

**URL Parameters**
- `provider`: `google` or `facebook`

**Response** `200 OK`
```json
{
  "success": true,
  "message": "google account unlinked successfully",
  "data": {
    "user": { ... }
  }
}
```

---

## Error Codes

| Status Code | Description |
|-------------|-------------|
| 200 | Success |
| 201 | Created |
| 400 | Bad Request |
| 401 | Unauthorized |
| 403 | Forbidden |
| 404 | Not Found |
| 409 | Conflict |
| 422 | Validation Error |
| 423 | Locked (Account locked) |
| 429 | Too Many Requests |
| 500 | Internal Server Error |

---

## Security Features

### Rate Limiting
- General API: 100 requests per 15 minutes
- Auth endpoints (login, register, forgot-password): 20 requests per hour

### Account Lockout
- Account locks after 5 failed login attempts
- Lockout duration: 2 hours
- Auto-unlock after lockout period

### Token Security
- Access tokens expire in 15 minutes
- Refresh tokens expire in 7 days
- Tokens stored in HTTP-only cookies
- Refresh token rotation on each refresh

### Password Security
- Minimum 8 characters
- Requires uppercase, lowercase, number, and special character
- Hashed with bcrypt (12 rounds)

---

## Testing with cURL

### Register
```bash
curl -X POST http://localhost:5000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "email": "test@example.com",
    "password": "Test@123456",
    "confirmPassword": "Test@123456",
    "firstName": "Test",
    "lastName": "User"
  }'
```

### Login
```bash
curl -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -c cookies.txt \
  -d '{
    "email": "test@example.com",
    "password": "Test@123456"
  }'
```

### Get Current User (with cookie)
```bash
curl -X GET http://localhost:5000/api/auth/me \
  -b cookies.txt
```

### Get Current User (with Bearer token)
```bash
curl -X GET http://localhost:5000/api/auth/me \
  -H "Authorization: Bearer <your_access_token>"
```

---

## License

MIT
