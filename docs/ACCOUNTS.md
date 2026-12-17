# Account API

The first account release provides email/password registration, login, logout, session lookup, and per-account scan history.

## Database setup

Set `DATABASE_URL` and, when required by the database provider, `DATABASE_SSL=true`. Run:

```sh
npm run migrate
```

Migrations are versioned in `schema_migrations` and can be run again safely. Back up the database before applying schema changes to an existing deployment.

## Endpoints

All endpoints are served from the same origin as the web interface.

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/v1/auth/register` | Create an account and sign in |
| POST | `/api/v1/auth/login` | Sign in |
| GET | `/api/v1/auth/me` | Read the current session |
| POST | `/api/v1/auth/logout` | Revoke the current session |\n| POST | `/api/v1/auth/change-password` | Change password and revoke all other sessions |\n| POST | `/api/v1/auth/logout-all` | Revoke every session for the signed-in account (all devices) |
| POST | `/api/v1/analyze-url` | Analyze a URL; accepts a valid account session or API key |
| GET | `/api/v1/scans` | Read the signed-in user's scan history |

Registration and login accept JSON with `email` and `password`. Passwords must contain 12–128 characters. Sessions use random opaque tokens in HttpOnly, SameSite=Strict cookies; only SHA-256 token hashes are stored in PostgreSQL. Production cookies include Secure. Passwords are stored using salted scrypt hashes. Authentication POST routes are throttled to 10 attempts per IP per 15 minutes. State-changing browser requests using a session cookie require a matching Origin host; requests without an Origin header are rejected. API-key integrations remain separate from cookie-based browser sessions.

Scan history stores only a URL hash, hostname, risk, score, reasons, and timestamp. It does not store the submitted full URL or its query string.

## Current limitations

- Email ownership is not verified yet. Do not treat an email address as verified identity.
- Password reset, email verification, and account deletion are not implemented yet. Password changes require the current password and invalidate all existing sessions; the current browser receives a fresh session.\n- Session revocation across all devices is available through `POST /api/v1/auth/logout-all`; the endpoint also clears the current browser cookie.
- There is no public admin registration or default administrator account.
- Account features require a configured PostgreSQL database and applied migrations.
- API-key authentication remains available for integrations.
