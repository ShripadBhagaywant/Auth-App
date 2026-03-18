# 🔐 Authentication & Authorization Service

A production-ready **Spring Boot** authentication system using **JWT cookies**, **Redis session tracking**, **Google OAuth2**, and **role-based access control (RBAC)**. Supports both local (email/password) and social login with full brute-force protection and token rotation.

---

## 📋 Table of Contents

- [Tech Stack](#tech-stack)
- [Architecture Overview](#architecture-overview)
- [Project Structure](#project-structure)
- [How It Works](#how-it-works)
  - [Request Lifecycle](#1-request-lifecycle)
  - [Register Flow](#2-register-flow)
  - [Login Flow](#3-login-flow)
  - [Token Refresh Flow](#4-token-refresh-flow)
  - [Logout Flow](#5-logout-flow)
  - [Google OAuth2 Flow](#6-google-oauth2-flow)
- [Security Design](#security-design)
  - [JWT + JTI Strategy](#jwt--jti-strategy)
  - [HttpOnly Cookie Transport](#httponly-cookie-transport)
  - [Account Locking](#account-locking)
  - [Redis Resilience](#redis-resilience)
  - [Role Hierarchy & Privileges](#role-hierarchy--privileges)
- [API Reference](#api-reference)
- [Configuration](#configuration)
- [Environment Variables](#environment-variables)
- [Running the Application](#running-the-application)
- [Data Model](#data-model)
- [Error Handling](#error-handling)
- [Bug Fixes & Decisions](#bug-fixes--decisions)

---

## Tech Stack

| Layer | Technology |
|---|---|
| Framework | Spring Boot 3.x |
| Security | Spring Security 6, JJWT |
| Database | MySQL 8 + Spring Data JPA |
| Session Store | Redis (Lettuce client) |
| Social Login | Spring OAuth2 Client (Google) |
| Mapping | ModelMapper |
| Logging | SLF4J + Logback + MDC (correlation IDs) |
| Build | Maven |

---

## Architecture Overview

```
Browser / React App (localhost:3000)
        │
        │  HttpOnly Cookies (access_token, refresh_token)
        ▼
Spring Boot API (port 8083)
        │
        ├── LoggingFilter          ← attaches correlation ID to every request
        ├── JwtAuthenticationFilter ← validates JWT + Redis JTI on every request
        ├── AuthorizationFilter    ← checks role/privilege on matched URL
        │
        ├── Controllers (thin — delegate only)
        │       AuthController   /api/v1/auth/**
        │       UserController   /api/v1/users/**
        │
        ├── Services (all business logic lives here)
        │       AuthServiceImpl  — register, login, refresh, logout, OAuth2
        │       UserServiceImpl  — CRUD, soft-delete, pagination, ownership checks
        │
        ├── Redis ← stores active JTI keys (auth:jti:{uuid} → userId, TTL=900s)
        └── MySQL ← stores users + refresh_tokens tables
```

### Token Architecture

| Token | Storage | Lifetime | Purpose |
|---|---|---|---|
| Access Token | `access_token` HttpOnly cookie | 15 minutes | Authenticate every API request |
| Refresh Token | `refresh_token` HttpOnly cookie + MySQL | 24 hours | Silently issue a new access token |
| JTI (JWT ID) | Redis key `auth:jti:{uuid}` | 15 minutes (TTL) | Enable instant logout before token expiry |

---

## Project Structure

```
src/main/java/com/example/app/authentication/authorization/
│
├── Security/
│   ├── WebSecurityConfig.java          # Filter chain, CORS, permit rules, role hierarchy
│   ├── JwtAuthenticationFilter.java    # Runs on every request — validates JWT + Redis JTI
│   ├── JwtService.java                 # JWT creation and claim extraction (JJWT)
│   ├── CookieService.java              # Creates, extracts, and deletes HttpOnly cookies
│   ├── CustomUserDetailsService.java   # Loads User from DB for Spring Security
│   ├── OAuth2LoginSuccessHandler.java  # Post-Google-login: sync user + issue tokens + redirect
│   └── OAuth2LoginFailureHandler.java  # Post-Google-failure: redirect with error param
│
├── controller/
│   ├── AuthController.java             # /api/v1/auth/** — register, login, refresh, logout, me
│   └── UserController.java             # /api/v1/users/** — CRUD with pagination and filtering
│
├── service/
│   ├── AuthService.java                # Interface
│   ├── UserService.java                # Interface
│   └── impl/
│       ├── AuthServiceImpl.java        # All auth logic — token generation, rotation, locking
│       └── UserServiceImpl.java        # User CRUD, soft-delete, JPA Specifications
│
├── entity/
│   ├── BaseEntity.java                 # @CreatedDate / @LastModifiedDate (auditing)
│   ├── User.java                       # UserDetails implementation — all user fields
│   ├── RefreshToken.java               # Stored refresh tokens with rotation audit chain
│   ├── Role.java                       # USER, ADMIN
│   └── Provider.java                   # LOCAL, GOOGLE, GITHUB
│
├── repository/
│   ├── UserRepository.java             # JPA + JpaSpecificationExecutor
│   └── RefreshTokenRepository.java     # findByToken, revokeAllUserTokens, findByJti
│
├── dtos/
│   ├── AuthRequest.java                # { email, password } — login DTO
│   ├── RegisterRequest.java            # { name, email, password, confirmPassword }
│   ├── UserLoginResponse.java          # { accessToken, refreshToken, tokenType, user }
│   ├── UserRegisterResponse.java       # { id, name, email, role, enabled }
│   ├── UserUpdateRequest.java          # { name, email, enabled, accountLocked }
│   └── PageResponse.java               # Wrapped Page<T> with pagination metadata
│
├── exception/
│   ├── GlobalExceptionHandler.java     # @RestControllerAdvice — maps every exception to JSON
│   ├── AuthException.java              # → 401
│   ├── AccountLockException.java       # → 423
│   ├── DuplicateResourceException.java # → 409
│   ├── ResourceNotFoundException.java  # → 404
│   └── ConfirmPasswordException.java   # → 400
│
├── filter/
│   └── LoggingFilter.java              # Attaches X-Correlation-Id to every request + MDC
│
├── config/
│   └── HelperConfig.java               # ModelMapper, PasswordEncoder, Redis, AuthManager beans
│
└── util/
    ├── UUIDHelper.java                 # Safe UUID parsing (→ 404 on invalid format)
    ├── UserSpecifications.java         # JPA Specification builder for dynamic filtering
    └── APIError.java                   # Structured error response record
```

---

## How It Works

### 1. Request Lifecycle

Every HTTP request goes through these layers in order:

```
1. LoggingFilter
   └─ Reads X-Correlation-Id header (validates UUID format to prevent log injection)
   └─ Generates fresh UUID if missing or invalid
   └─ Stores in SLF4J MDC → appears in every log line for this request
   └─ Writes it back in response header

2. Spring Security FilterChain
   └─ JwtAuthenticationFilter (your custom filter, added before UsernamePasswordAuthenticationFilter)
       ├─ Reads access_token cookie
       ├─ If null → passes through as anonymous
       ├─ If present:
       │   ├─ Extracts email (sub) + JTI (jti) from JWT
       │   ├─ Checks Redis: hasKey("auth:jti:{jti}")
       │   │   └─ If Redis DOWN → falls back to JWT-only validation (degraded mode)
       │   ├─ Validates JWT signature + expiry
       │   ├─ Loads User from DB (CustomUserDetailsService)
       │   ├─ Checks isEnabled() && isAccountNonLocked()
       │   └─ Sets SecurityContextHolder authentication
       └─ If JTI missing or token invalid → deletes cookie, throws AuthException → 401

3. AuthorizationFilter
   └─ Checks if authenticated user has required authority for the URL/method

4. Controller → Service → Repository
   └─ @AuthenticationPrincipal injects the current User into controller methods
   └─ All write operations are @Transactional

5. GlobalExceptionHandler
   └─ Catches any exception (including from filters via resolver.resolveException())
   └─ Returns structured APIError JSON: { timestamp, status, error, message, path, traceId }
```

---

### 2. Register Flow

**Endpoint:** `POST /api/v1/auth/register`

```
Request body validated (@Valid Bean Validation)
        │
        ▼
password == confirmPassword ?
        │ NO → ConfirmPasswordException → 400
        │ YES ↓
Check email in DB
        ├─ User exists + deleted=true → "Contact support to restore" → 409
        ├─ User exists + provider=GOOGLE → "Use Google login" → 409
        └─ User exists + active → "Email already in use" → 409
        │
        ▼ (email is free)
Build User entity
  name, email, BCrypt(password), role=USER, provider=LOCAL, enabled=true
        │
        ▼
userRepository.save(user)
        │
        ▼
Return 201 Created
  Location: /api/v1/users/{id}
  Body: UserRegisterResponse { id, name, email, role, enabled }
```

> **Note:** Registration does not auto-login. The client must call `/login` separately.

---

### 3. Login Flow

**Endpoint:** `POST /api/v1/auth/login`

```
Load user by email (filter: !deleted)
        │ Not found → AuthException("Invalid credentials") → 401
        ▼
Provider check
        │ provider != LOCAL → "Please login using GOOGLE" → 401
        ▼
unlockIfEligible(user)                         ← CRITICAL step
        │ if accountLocked && lockTime + 15min < now()
        │     → set accountLocked=false, lockTime=null, failedAttempts=0
        │     → saveAndFlush() ← must persist BEFORE the lock check
        ▼
handleAccountLocking(user, rawPassword)
        ├─ isAccountNonLocked() == false → AccountLockException → 423
        ├─ passwordEncoder.matches() == false
        │       → failedAttempts++
        │       → if attempts >= 5: accountLocked=true, lockTime=now()
        │       → saveAndFlush()
        │       → AuthException("Invalid credentials") → 401
        └─ password correct → failedAttempts=0, lockTime=null, saveAndFlush()
        ▼
generateAuthResponse(user, response)
        ├─ Generate JTI (UUID) + refreshTokenStr (UUID)
        ├─ jwtService.generateToken(user, jti) → signed JWT
        ├─ saveRefreshToken(user, refreshTokenStr, jti) → MySQL row
        ├─ redisTemplate.set("auth:jti:{jti}", userId, 900s TTL)
        └─ Set cookies: access_token (900s) + refresh_token (86400s)
        ▼
Return 200 OK
  Body: UserLoginResponse { accessToken, refreshToken, tokenType, user }
```

---

### 4. Token Refresh Flow

**Endpoint:** `POST /api/v1/auth/refresh`

Called automatically by the frontend when it gets a 401, to silently issue a new access token.

```
Read refresh_token cookie
        │ null → AuthException("Refresh token missing") → 401
        ▼
refreshTokenRepository.findByToken(token)
        │ not found → AuthException("Invalid Refresh Token") → 401
        ▼
Validate stored token
        ├─ expiryDate < now() OR revoked == true
        │       → delete token row, throw AuthException → 401
        └─ user.isDeleted() == true
                → delete token row, throw AuthException("Account deactivated") → 401
        ▼
Token rotation (full audit trail — NO in-place mutation)
        ├─ oldToken.setRevoked(true)
        ├─ oldToken.setReplacedByToken(newRefreshTokenStr)  ← audit chain
        ├─ refreshTokenRepository.save(oldToken)
        ├─ redisTemplate.delete("auth:jti:{oldJti}")        ← kill old access token
        ├─ saveRefreshToken(user, newRefreshTokenStr, newJti) ← insert NEW row
        └─ redisTemplate.set("auth:jti:{newJti}", userId, 900s TTL)
        ▼
Set new cookies + return 200 OK
```

---

### 5. Logout Flow

**Endpoint:** `POST /api/v1/auth/logout`

```
Read access_token cookie
        ▼
Extract JTI + email from JWT (errors swallowed — logout must always succeed)
        ▼
redisTemplate.delete("auth:jti:{jti}")
        └─ Access token is now dead immediately (before JWT expiry)
        ▼
refreshTokenRepository.revokeAllUserTokens(user)
        └─ Bulk UPDATE: revoked=true for all active tokens (all devices)
        ▼
Set MaxAge=0 on both cookies
        └─ Browser immediately removes access_token + refresh_token
        ▼
Return 204 No Content
```

---

### 6. Google OAuth2 Flow

```
User navigates to /oauth2/authorization/google
        ▼
Spring redirects to Google consent page
(with client-id, redirect_uri=/login/oauth2/code/google, scope=email+profile)
        ▼
User approves → Google redirects to /login/oauth2/code/google?code=...
        ▼
Spring exchanges code for Google access token, fetches user profile
        ▼
OAuth2LoginSuccessHandler.onAuthenticationSuccess()
        ├─ Extract email + name from OAuth2User
        ├─ userRepository.findByEmail(email)
        │       found → use existing user
        │       not found → create new User:
        │                   provider=GOOGLE, role=USER, enabled=true
        │                   password="OAUTH2_USER_{UUID}" (placeholder, never used)
        ▼
authService.generateAuthResponse(user, response)
        └─ Same token flow as normal login (JWT + refresh token + cookies)
        ▼
Redirect to: ${security.frontend-url}/dashboard
        └─ Browser follows redirect with cookies already set → authenticated
```

**On failure:** `OAuth2LoginFailureHandler` redirects to `/api/v1/auth/error?message=...`

---

## Security Design

### JWT + JTI Strategy

Each JWT contains a **JTI (JWT ID)** — a UUID unique to that session. On every request:

1. The filter extracts the JTI from the token
2. Checks `auth:jti:{jti}` exists in Redis
3. If the key is missing → session is invalid, cookie is cleared, 401 returned

**Why this matters:** JWTs are normally irrevocable until expiry. The JTI pattern adds a server-side kill switch — deleting the Redis key instantly invalidates the token, enabling true logout, ban enforcement, and session revocation even before the 15-minute JWT expires.

```
JWT Token lifetime:  |------ 15 min -------|
JTI Redis key:       |-----| (deleted on logout → token dead immediately)
```

### HttpOnly Cookie Transport

Tokens are sent as `HttpOnly` cookies, not `Authorization: Bearer` headers. This means:

- JavaScript **cannot** read the token → immune to XSS token theft
- The browser sends cookies automatically on every request to the same domain
- `SameSite=Lax` prevents CSRF: cookies are blocked on cross-site sub-requests
- `Secure=true` in production ensures cookies only travel over HTTPS

### Account Locking

| Scenario | Behaviour |
|---|---|
| Wrong password | `failedAttempts` incremented and saved to DB |
| 5 consecutive failures | `accountLocked=true`, `lockTime=now()` saved to DB |
| Login attempt while locked | `AccountLockException` → HTTP 423 Locked |
| Login attempt after 15 minutes | `unlockIfEligible()` resets all fields + persists BEFORE credential check |
| Successful login | `failedAttempts=0`, `lockTime=null` saved to DB |

> **Key design note:** `unlockIfEligible()` is called in `AuthServiceImpl.login()` with `saveAndFlush()` before the credential check. The unlock must be persisted to the database before the lock check runs — otherwise the user can never auto-unlock without admin intervention.

### Redis Resilience

The JWT filter has a **two-mode design**:

```java
// Normal mode (Redis UP)
boolean isJtiActive = redisTemplate.hasKey("auth:jti:" + jti);  // true = valid session

// Degraded mode (Redis DOWN)
// catch block sets isJtiActive = true → falls back to JWT-only validation
// Logged as WARN — service stays up, security slightly reduced
```

Lettuce is configured with fast timeouts (500ms connect + 500ms command) and `DisconnectedBehavior.REJECT_COMMANDS` so a Redis outage fails fast rather than hanging requests.

### Role Hierarchy & Privileges

```
ROLE_ADMIN > ROLE_USER  (admin automatically has all user privileges)
```

| Authority | Who has it | Endpoints protected |
|---|---|---|
| `READ_PRIVILEGE` | Everyone authenticated | `GET /api/v1/users/**` |
| `WRITE_PRIVILEGE` | USER + ADMIN | `POST /api/v1/users` |
| `DELETE_PRIVILEGE` | ADMIN only | `DELETE /api/v1/users/{id}`, `PATCH /{id}/restore` |
| `ROLE_ADMIN` | ADMIN only | Admin-only `UserUpdateRequest` fields |

---

## API Reference

### Auth Endpoints (`/api/v1/auth`)

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/register` | Public | Register a new user |
| `POST` | `/login` | Public | Login with email + password |
| `POST` | `/logout` | Cookie | Invalidate session (all devices) |
| `POST` | `/refresh` | Cookie | Rotate tokens silently |
| `GET` | `/me` | Cookie | Get current authenticated user |
| `GET` | `/error` | Public | OAuth2 failure redirect target |

### User Endpoints (`/api/v1/users`)

| Method | Path | Authority | Description |
|---|---|---|---|
| `GET` | `/` | `READ_PRIVILEGE` | List users with filters + pagination |
| `GET` | `/{id}` | `READ_PRIVILEGE` | Get single user |
| `POST` | `/` | `WRITE_PRIVILEGE` | Create user (admin creates on behalf) |
| `PUT` | `/{id}` | Owner or `ROLE_ADMIN` | Update user profile |
| `DELETE` | `/{id}` | `DELETE_PRIVILEGE` | Soft-delete user |
| `PATCH` | `/{id}/restore` | `DELETE_PRIVILEGE` | Restore soft-deleted user |

### Query Parameters for `GET /api/v1/users`

| Param | Type | Example | Description |
|---|---|---|---|
| `email` | String | `john` | Partial match (SQL LIKE) |
| `role` | Role enum | `ADMIN` | Filter by role |
| `provider` | Provider enum | `GOOGLE` | Filter by auth provider |
| `deleted` | Boolean | `false` | Filter by soft-delete status |
| `page` | int | `0` | Page number (0-indexed) |
| `size` | int | `10` | Page size (capped at 100) |
| `sort` | String | `id,desc` | Sort field and direction |

### OAuth2 Endpoints

| Path | Description |
|---|---|
| `/oauth2/authorization/google` | Start Google OAuth2 flow (redirect here from frontend) |
| `/login/oauth2/code/google` | Google callback (handled by Spring automatically) |

---

## Configuration

### `application.yml`

```yaml
server:
  port: 8083

spring:
  datasource:
    url: jdbc:mysql://localhost:3306/book_store
    username: root
    password: your_password
    driver-class-name: com.mysql.cj.jdbc.Driver
  jpa:
    hibernate:
      ddl-auto: update
    show-sql: true

  data:
    redis:
      host: ${REDIS_HOST:localhost}
      port: ${REDIS_PORT:6379}
      password: ${REDIS_PASSWORD:}
      timeout: 500ms
      connect-timeout: 500ms
      lettuce:
        shutdown-timeout: 100ms
        pool:
          max-active: 8
          max-idle: 8
          min-idle: 0
          max-wait: 500ms

  security:
    oauth2:
      client:
        registration:
          google:
            client-id: ${GOOGLE_CLIENT_ID}
            client-secret: ${GOOGLE_CLIENT_SECRET}
            scope:
              - email
              - profile

security:
  jwt:
    secret: ${JWT_SECRET}
    issuer: ${JWT_ISSUER:auth-app}
    access-ttl-seconds: 900        # 15 minutes
    refresh-ttl-seconds: 86400     # 24 hours
    access-token-cookie-name: access_token
    refresh-token-cookie-name: refresh_token
    cookie-secure: false           # true in production (HTTPS only)
    cookie-http-only: true
    cookie-same-site: Lax
    cookie-domain: localhost       # your domain in production
  frontend-url: ${FRONTEND_URL:http://localhost:3000}
```

---

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `JWT_SECRET` | Yes | Base64-encoded HMAC-SHA256 key (min 256 bits / 32 bytes) |
| `JWT_ISSUER` | No | JWT `iss` claim value. Default: `auth-app` |
| `GOOGLE_CLIENT_ID` | Yes (OAuth2) | From Google Cloud Console |
| `GOOGLE_CLIENT_SECRET` | Yes (OAuth2) | From Google Cloud Console |
| `REDIS_HOST` | No | Redis hostname. Default: `localhost` |
| `REDIS_PORT` | No | Redis port. Default: `6379` |
| `REDIS_PASSWORD` | No | Redis password (empty by default) |
| `FRONTEND_URL` | No | Frontend origin for CORS + OAuth2 redirect. Default: `http://localhost:3000` |

### Generating a secure JWT secret

```bash
# Option 1: openssl
openssl rand -base64 32

# Option 2: Java
import java.util.Base64;
import java.security.SecureRandom;
byte[] key = new byte[32];
new SecureRandom().nextBytes(key);
System.out.println(Base64.getEncoder().encodeToString(key));
```

---

## Running the Application

### Prerequisites

- Java 17+
- Maven 3.8+
- MySQL 8 running on port 3306
- Redis running on port 6379

### Steps

```bash
# 1. Clone the repository
git clone <your-repo-url>
cd authentication-authorization

# 2. Create the database
mysql -u root -p -e "CREATE DATABASE book_store;"

# 3. Set environment variables
export JWT_SECRET=your_base64_secret_here
export GOOGLE_CLIENT_ID=your_google_client_id
export GOOGLE_CLIENT_SECRET=your_google_client_secret

# 4. Run
mvn spring-boot:run
```

### Verify it's running

```bash
# Health check (should return 401 — security is working)
curl -i http://localhost:8083/api/v1/users

# Register a user
curl -X POST http://localhost:8083/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "name": "John Doe",
    "email": "john@example.com",
    "password": "Password1!",
    "confirmPassword": "Password1!"
  }'

# Login
curl -i -X POST http://localhost:8083/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -c cookies.txt \
  -d '{
    "email": "john@example.com",
    "password": "Password1!"
  }'

# Call protected endpoint using the saved cookie
curl -i http://localhost:8083/api/v1/auth/me \
  -b cookies.txt
```

---

## Data Model

### `users` table

| Column | Type | Notes |
|---|---|---|
| `id` | UUID | Primary key, auto-generated |
| `user_email` | VARCHAR(300) | Unique, used as username |
| `user_name` | VARCHAR(500) | Display name |
| `user_password` | VARCHAR | BCrypt hash. OAuth2 users have `OAUTH2_USER_{UUID}` placeholder |
| `role` | ENUM string | `USER` or `ADMIN` |
| `provider` | ENUM string | `LOCAL`, `GOOGLE`, or `GITHUB` |
| `enabled` | BOOLEAN | false = account disabled |
| `account_locked` | BOOLEAN | true = brute-force locked |
| `failed_attempts` | INT | Consecutive wrong password count |
| `deleted` | BOOLEAN | Soft-delete flag |
| `lock_time` | DATETIME | When account was locked (used for 15-min auto-unlock) |
| `created_at` | DATETIME | Auto-populated by Spring Data auditing |
| `updated_at` | DATETIME | Auto-populated by Spring Data auditing |

**Indexes:** `idx_user_role`, `idx_user_deleted`, `idx_auth_provider`

### `refresh_tokens` table

| Column | Type | Notes |
|---|---|---|
| `id` | UUID | Primary key |
| `token` | VARCHAR | Random UUID stored in cookie |
| `jti` | VARCHAR | JTI of the paired access token (used to kill Redis key on rotation) |
| `expiry_date` | TIMESTAMP | Token expiry instant |
| `user_id` | UUID | FK → users.id |
| `revoked` | BOOLEAN | true after logout or rotation |
| `replaced_by_token` | VARCHAR | New token value when this was rotated (audit chain) |
| `created_at` | DATETIME | Auto-populated |
| `updated_at` | DATETIME | Auto-populated |

**Indexes:** `idx_token`, `idx_user_id`, `idx_jti`

---

## Error Handling

All errors return a consistent `APIError` JSON structure:

```json
{
  "timeStamp": "2025-01-01T12:00:00",
  "status": "UNAUTHORIZED",
  "error": "Authentication Failed",
  "message": "Invalid credentials",
  "path": "/api/v1/auth/login",
  "traceId": 123456789
}
```

| Exception | HTTP Status | Scenario |
|---|---|---|
| `AuthException` | 401 Unauthorized | Invalid credentials, expired session, bad token |
| `AccountLockException` | 423 Locked | Too many failed login attempts |
| `BadCredentialsException` | 401 Unauthorized | Spring Security internal credential error |
| `ExpiredJwtException` | 401 Unauthorized | JWT past its expiry date |
| `SignatureException` / `MalformedJwtException` | 401 Unauthorized | Tampered or malformed token |
| `AccessDeniedException` | 403 Forbidden | Insufficient privilege for the endpoint |
| `ResourceNotFoundException` | 404 Not Found | User ID not found |
| `DuplicateResourceException` | 409 Conflict | Email already registered |
| `ConfirmPasswordException` | 400 Bad Request | Passwords don't match |
| `MethodArgumentNotValidException` | 400 Bad Request | Bean Validation failures |
| `Exception` (catch-all) | 500 Internal Server Error | Unexpected errors (logged with stack trace) |

The `traceId` field is `message.hashCode()` — useful for correlating frontend errors with backend logs alongside the `X-Correlation-Id` header.

---

## Bug Fixes & Decisions

These are the key issues fixed during development and the reasoning behind each decision.

| # | File | Bug | Fix |
|---|---|---|---|
| 1 | `OAuth2LoginSuccessHandler` | Redirected to `/api/v1/auth/me` (backend JSON endpoint) after Google login — browser received raw JSON instead of the React app | Redirect to `${security.frontend-url}/dashboard` |
| 2 | `OAuth2LoginSuccessHandler` | Unused injected fields (`JwtService`, `CookieService`, `RedisTemplate`) — dead code exposing internals | Removed all three; token logic already delegated to `authService.generateAuthResponse()` |
| 3 | `AuthServiceImpl.login()` | Missing `unlockIfEligible()` call before lock check — users with expired lockouts could never auto-unlock without admin intervention | Call `unlockIfEligible(user)` with `saveAndFlush()` before `handleAccountLocking()` |
| 4 | `AuthServiceImpl.refreshToken()` | Mutated existing `RefreshToken` row in-place — lost audit trail, `replacedByToken` field never used, token reuse undetectable | Revoke old row + populate `replacedByToken` + insert new row |
| 5 | `AuthController.register()` | `fromCurrentRequest().path("/api/v1/users/{id}")` produced a double-path Location header like `/api/v1/auth/register/api/v1/users/{id}` | Changed to `fromCurrentContextPath().path("/api/v1/users/{id}")` |
| 6 | `AuthController.GET /me` | Unreachable `if (user == null)` null check — Spring Security rejects unauthenticated requests before they reach the controller | Removed the check — trust the security filter chain |
| 7 | `WebSecurityConfig` | No CORS configuration — frontend at `localhost:3000` could not send cookie-based requests cross-origin | Added `CorsConfigurationSource` bean with `allowCredentials(true)` |
| 8 | `WebSecurityConfig` | Missing `/login/oauth2/**` in permit list — JWT filter intercepted the Google callback URL and returned 401 before the success handler ran | Added `/login/oauth2/**` to `.permitAll()` |
| 9 | `WebSecurityConfig` | Missing `/favicon.ico` permit — browser auto-requests favicon, causing `NoResourceFoundException` stack trace in logs | Added `/favicon.ico` to `.permitAll()` |
| 10 | `UserServiceImpl.getCurrentUserIsAdmin()` | No null check on `getAuthentication()` — NPE when called in an anonymous/unauthenticated context | Added `if (auth == null \|\| !auth.isAuthenticated()) return false` guard |
| 11 | `LoggingFilter` | Blindly trusted incoming `X-Correlation-Id` header — allowed log injection via crafted header values | Validate against UUID regex before using; generate fresh UUID if pattern doesn't match |
| 12 | `User.isAccountNonLocked()` (previous version) | Had silent auto-unlock logic that was never persisted — user re-locked on next DB load | Moved unlock to `AuthServiceImpl.unlockIfEligible()` with explicit `saveAndFlush()` |
| 13 | `application.yml` (previous version) | OAuth2 client config broken on single line; wrong prefix `security.oauth2` instead of `spring.security.oauth2` — app failed to start | Fixed YAML indentation and moved under `spring.security.oauth2` |

---

## Logging

Logback is configured to include the `correlationId` MDC key in every log line:

```
%d{yyyy-MM-dd HH:mm:ss} [%thread] [%X{correlationId}] %-5level %logger{36} - %msg%n
```

Example output:
```
2025-01-01 12:00:00 [http-nio-8083-exec-1] [a1b2c3d4-...] INFO  AuthServiceImpl - Session created for user: john@example.com | Provider: LOCAL | JTI: e5f6...
```

The `X-Correlation-Id` is also returned in the HTTP response header so the frontend can reference it when reporting errors.

---

*Built with Spring Boot 3 · Spring Security 6 · JJWT · Redis · MySQL*
