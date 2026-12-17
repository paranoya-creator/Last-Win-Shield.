# Last Win Shield — roadmap

## Phase 1: API foundation
- Node.js HTTP API, health endpoint, URL validation, conservative heuristic scoring.
- Authentication, rate limiting, security headers, automated tests.

## Phase 2: Threat intelligence and persistence
- Optional Google Safe Browsing reputation adapter with explicit unavailable/not-configured states.
- PostgreSQL scan history stores a SHA-256 URL hash rather than the submitted full URL.
- Database migrations and health reporting.

## Phase 3: Cyber Analyst
- Evidence-based Russian explanations of findings, possible consequences, and recommended actions.
- Clear separation of heuristic signals, provider matches, and model-generated content.
- Current implementation uses deterministic templates; no generative AI model is connected yet.
- Never label a URL definitely safe based only on the absence of a reputation match.

## Phase 4: Clients and integrations
- Web dashboard and browser integration.
- Android app and platform-supported protection features.
- iOS app within Apple platform and permission restrictions.
- Telegram and Discord integrations after core API stabilizes.

## Platform reality
A server cannot silently intercept every link or file on every device. Android, iOS, and web each require separate client implementations and explicit permissions. iOS capabilities are more restricted than Android.

## Security rules
- Never commit secrets, API keys, passwords, or private certificates.
- Do not fetch arbitrary submitted URLs from the API server.
- Treat URLs, filenames, and metadata as untrusted input.
- Keep provider verdicts, heuristic estimates, and AI explanations distinguishable.
