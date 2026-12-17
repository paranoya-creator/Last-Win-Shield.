# Security baseline

## API access
- In production, set a strong random API_KEY. Requests to /api/* must include an Authorization: Bearer token.
- The in-memory rate limiter allows up to 60 API requests per minute per observed client address. It resets on restart and is not a distributed limiter.
- If the service is behind a reverse proxy, configure that proxy to overwrite X-Forwarded-For. Do not trust client-supplied forwarding headers at the public edge.

## Data storage
- PostgreSQL is optional for local development. Apply schema with npm run migrate after setting DATABASE_URL.
- Scan events store a SHA-256 hash of the submitted URL, not its raw query string or path. The hostname and risk metadata are retained.

## Current limitations
- The analyzer does not open submitted URLs or download files. If GOOGLE_SAFE_BROWSING_API_KEY is configured, the submitted URL is sent to the fixed Google Safe Browsing endpoint for reputation checking; review provider terms and privacy requirements before enabling it.
- Heuristic risk is not a malware verdict. Low risk does not mean safe.
- API_KEY is a shared service key, not end-user identity or account authentication.
- Rate limiting is process-local; use a trusted gateway or shared store for multi-instance deployments.
- Configure TLS at the hosting platform or trusted reverse proxy.
