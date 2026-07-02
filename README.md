# Spring Boot JWT Authentication &amp; Authorization (RBAC + Scopes)

A self-contained, runnable Spring Boot 3 project demonstrating JWT-based
authentication and two layers of authorization:

- **RBAC (Role-Based Access Control)** — coarse-grained, e.g. `ROLE_ADMIN`
- **Scopes** — fine-grained, OAuth2-style permissions, e.g. `profile:write`

It follows the classic Spring Security JWT pattern (custom
`UsernamePasswordAuthenticationFilter` for login + `OncePerRequestFilter`
for token verification) but updated for **Spring Boot 3 / Spring Security 6**,
which removed `WebSecurityConfigurerAdapter` in favor of a `SecurityFilterChain`
bean.

---

## 1. How it works

```
┌─────────┐   1. POST /api/auth/login          ┌──────────────────────────┐
│ Client  │  {username, password}  ───────────▶│ JwtAuthenticationFilter   │
│         │                                     │ (extends UsernamePassword-│
│         │◀─────────────────────────────────── │  AuthenticationFilter)   │
│         │   2. { accessToken, refreshToken }  └──────────────────────────┘
│         │
│         │   3. GET /api/user/profile
│         │      Authorization: Bearer <accessToken>
│         │ ───────────────────────────────────▶┌──────────────────────────┐
│         │                                      │ JwtAuthorizationFilter   │
│         │                                      │ (OncePerRequestFilter)   │
│         │                                      │  - validates signature   │
│         │                                      │  - reads roles + scope   │
│         │                                      │  - populates             │
│         │                                      │    SecurityContext       │
│         │                                      └──────────────────────────┘
│         │                                                   │
│         │                                                   ▼
│         │                                      ┌──────────────────────────┐
│         │◀───────────────────────────────────  │ Controller + @PreAuthorize│
└─────────┘   4. 200 OK / 403 Forbidden          └──────────────────────────┘
```

1. The client authenticates once with a username/password.
2. `JwtAuthenticationFilter` intercepts `POST /api/auth/login`, delegates
   credential checking to Spring's `AuthenticationManager`, and — on success —
   issues a signed JWT **access token** (15 min default) and **refresh token**
   (7 days default). Roles and scopes are embedded directly in the access
   token as claims, so no DB round-trip is needed to authorize later requests.
3. The client sends the access token as `Authorization: Bearer <token>` on
   every subsequent request.
4. `JwtAuthorizationFilter` runs once per request: verifies the signature and
   expiry, decodes the `roles` and `scope` claims into Spring Security
   `GrantedAuthority` objects, and puts them in the `SecurityContext`.
5. Spring Security then enforces authorization at two levels:
   - **URL-pattern rules** in `SecurityConfig` (e.g. `/api/admin/**` requires `ROLE_ADMIN`)
   - **Method-level `@PreAuthorize`** in controllers, for role checks, scope
     checks, or both combined.

### Roles vs. Scopes — why both?

| | Roles (RBAC) | Scopes |
|---|---|---|
| Answers | "What *kind* of user is this?" | "What is *this token* allowed to do?" |
| Granularity | Coarse (USER / MANAGER / ADMIN) | Fine (`profile:read`, `reports:read`, `admin:manage`) |
| Typical use | Gate whole sections of the API | Gate individual actions/endpoints |
| Spring check | `hasRole("ADMIN")` / `hasAnyRole(...)` | `hasAuthority("SCOPE_profile:write")` |

A `Role` entity owns a set of `Scope`s (see `Role.java`), so assigning a user
the `ROLE_ADMIN` role automatically grants every scope bundled into that role.
This mirrors how OAuth2 authorization servers issue scoped access tokens,
without needing a full OAuth2/OIDC server for a simple internal API.

---
Test

1. sign up
![alt text](jwt-rbac-demo/screenshot/image.png)

2. token generator 
![alt text](jwt-rbac-demo/screenshot/image-1.png)

2.1 Global set up of token
Script: Pre request for every new token no caching
![alt text](jwt-rbac-demo/screenshot/image-2.png)
pm.globals.unset("token");
Script: POst response for setting global token
![alt text](jwt-rbac-demo/screenshot/image-3.png)

pm.globals.unset("token");

const body = pm.response.json();
if (body && body.accessToken) {
  const full = `${body.tokenType || 'Bearer'} ${body.accessToken}`;
  pm.globals.set("token", full);
}

whoami
![alt text](jwt-rbac-demo/screenshot/image-4.png)
set up of token 
![alt text](jwt-rbac-demo/screenshot/image-5.png)

manager's report: testing if user role can access
403 for User Role
![alt text](jwt-rbac-demo/screenshot/image-6.png)

admin
![alt text](jwt-rbac-demo/screenshot/image-7.png)
![alt text](jwt-rbac-demo/screenshot/image-8.png)




## 2. Project layout

```
src/main/java/com/example/jwtrbac/
├── JwtRbacApplication.java        Spring Boot entry point
├── config/
│   ├── SecurityConfig.java        SecurityFilterChain, CORS, filter registration
│   └── DataSeeder.java            Seeds roles/scopes/demo users on startup
├── security/
│   ├── SecurityConstants.java     Binds to app.jwt.* in application.yml
│   ├── JwtUtils.java              Token generation, parsing, validation
│   ├── JwtAuthenticationFilter.java   Handles POST /api/auth/login
│   └── JwtAuthorizationFilter.java    Validates Bearer token on every request
├── model/
│   ├── User.java                  implements UserDetails
│   ├── Role.java                  RBAC role, owns a set of Scopes
│   ├── ERole.java                 ROLE_USER / ROLE_MANAGER / ROLE_ADMIN
│   └── Scope.java                 Fine-grained permission string
├── repository/                    Spring Data JPA repositories
├── service/
│   ├── UserService.java           Signup / registration (BCrypt hashing)
│   └── CustomUserDetailsService.java
├── controller/
│   ├── AuthController.java        POST /api/auth/signup
│   └── ResourceController.java    Example protected endpoints (role + scope)
├── dto/                           Request/response payloads
└── exception/
    └── GlobalExceptionHandler.java
src/main/resources/
├── application.yml                Server, DB, and JWT configuration
└── data.sql
```

---

## 3. Running it

Requires **Java 17+** and **Maven 3.8+**. Uses an in-memory H2 database, so
there's nothing to install or configure — it just runs.

```bash
mvn spring-boot:run
```

The app starts on `http://localhost:8080`. On startup, `DataSeeder` creates
three roles, four scopes, and three demo accounts:

| Username     | Password       | Role         | Scopes granted                                        |
|--------------|----------------|--------------|--------------------------------------------------------|
| `alice`      | `Password123!` | ROLE_USER    | `profile:read`, `profile:write`                        |
| `mia_manager`| `Password123!` | ROLE_MANAGER | `profile:read`, `profile:write`, `reports:read`         |
| `admin`      | `Password123!` | ROLE_ADMIN   | all of the above + `admin:manage`                       |

(H2 console, for inspecting the seeded data, is available at
`http://localhost:8080/h2-console` — JDBC URL `jdbc:h2:mem:jwtdb`, user `sa`,
empty password.)

---

## 4. API walkthrough

### 4.1 Sign up a new user (public)

```bash
curl -X POST http://localhost:8080/api/auth/signup \
  -H "Content-Type: application/json" \
  -d '{
        "username": "bob",
        "email": "bob@example.com",
        "password": "Password123!"
      }'
```

Response `201 Created`:
```json
{ "id": 4, "username": "bob", "email": "bob@example.com", "roles": ["ROLE_USER"], "scopes": ["profile:read","profile:write"] }
```

### 4.2 Log in (public — issues the JWT)

```bash
curl -i -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{ "username": "admin", "password": "Password123!" }'
```

Response `200 OK`:
```json
{
  "tokenType": "Bearer",
  "accessToken": "eyJhbGciOiJIUzI1NiJ9...",
  "refreshToken": "eyJhbGciOiJIUzI1NiJ9...",
  "expiresInMs": 899987
}
```

A bad password returns `401 Unauthorized` with `{"error": "Invalid username or password"}`.

### 4.3 Access a protected endpoint without a token

```bash
curl -i http://localhost:8080/api/whoami
```
`401/403` — no `Authorization` header, so the SecurityContext is never
populated and `anyRequest().authenticated()` rejects it.

### 4.4 Access it with a valid token

```bash
TOKEN="<paste accessToken from 4.2>"

curl -i http://localhost:8080/api/whoami \
  -H "Authorization: Bearer $TOKEN"
```
`200 OK` with the caller's username, roles, and scopes.

### 4.5 Scope-gated endpoint

```bash
# alice has SCOPE_profile:write -> succeeds
curl -X PUT http://localhost:8080/api/user/profile -H "Authorization: Bearer $ALICE_TOKEN"
```

### 4.6 Role-gated endpoints (RBAC)

```bash
# Only ROLE_ADMIN can reach this — enforced both by the URL rule in
# SecurityConfig (/api/admin/**) and again via @PreAuthorize for defense in depth.
curl http://localhost:8080/api/admin/dashboard -H "Authorization: Bearer $ADMIN_TOKEN"   # 200
curl http://localhost:8080/api/admin/dashboard -H "Authorization: Bearer $ALICE_TOKEN"   # 403
```

### 4.7 Combined role + scope check

```bash
# Requires ROLE_MANAGER or ROLE_ADMIN *and* SCOPE_reports:read
curl http://localhost:8080/api/manager/reports -H "Authorization: Bearer $MANAGER_TOKEN"  # 200
curl http://localhost:8080/api/manager/reports -H "Authorization: Bearer $ALICE_TOKEN"    # 403 (wrong role)
```

---

## 5. Endpoint summary

| Method | Path                              | Auth required            | Notes |
|--------|------------------------------------|---------------------------|-------|
| POST   | `/api/auth/signup`                | Public                    | Registers a user, defaults to ROLE_USER |
| POST   | `/api/auth/login`                 | Public                    | Handled by `JwtAuthenticationFilter`, not a controller |
| GET    | `/api/whoami`                     | Any authenticated user    | Returns caller's identity, roles, scopes |
| GET    | `/api/user/profile`               | `SCOPE_profile:read`      | Fine-grained scope check |
| PUT    | `/api/user/profile`                | `SCOPE_profile:write`     | Fine-grained scope check |
| GET    | `/api/manager/reports`            | `ROLE_MANAGER`/`ROLE_ADMIN` **and** `SCOPE_reports:read` | Combined RBAC + scope |
| GET    | `/api/admin/dashboard`            | `ROLE_ADMIN`               | Pure RBAC |
| POST   | `/api/admin/users/{username}/disable` | `ROLE_ADMIN` **and** `SCOPE_admin:manage` | Combined RBAC + scope |

---

## 6. Security notes / production checklist

This is a learning/demo project. Before using anything like it in
production, at minimum:

- **Move the JWT secret out of `application.yml`** into an environment
  variable or secrets manager (`APP_JWT_SECRET`), and use a properly
  generated random 256-bit+ key — never a hardcoded string checked into git.
- **Don't let signup accept arbitrary roles.** `SignupRequest.roles` is left
  open here purely so the demo is easy to exercise via curl. In a real app,
  self-service signup should always default to the lowest-privilege role;
  elevated roles should only be grantable by an existing admin through a
  protected endpoint.
- **Implement refresh token rotation and revocation.** This demo issues a
  refresh token but doesn't yet expose a `/refresh` endpoint or a token
  blacklist/allowlist — add persistent storage (DB or Redis) for refresh
  tokens if you need logout-everywhere or revocation semantics.
- **Swap H2 for a real database** (PostgreSQL/MySQL) and replace `data.sql`
  seeding with a proper migration tool (Flyway/Liquibase).
- **Rate-limit `/api/auth/login`** to slow down credential-stuffing attempts.
- **Restrict CORS** `allowedOriginPatterns` to your actual front-end origin(s)
  instead of `*`.
- Consider shortening the access token lifetime further and relying on
  refresh tokens for long-lived sessions, and always serve everything over
  HTTPS/TLS in any non-local environment.

---

## 7. Tech stack

- Spring Boot 3.3 / Spring Security 6 (`SecurityFilterChain`, `@EnableMethodSecurity`)
- Spring Data JPA + H2 (in-memory)
- `io.jsonwebtoken` (jjwt) 0.11.5 for HMAC-SHA256 signed JWTs
- BCrypt password hashing
- Lombok
- Java 17
