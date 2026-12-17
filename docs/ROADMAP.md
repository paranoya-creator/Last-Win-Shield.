# Last Win Shield — roadmap

## Phase 1: API foundation
- Node.js HTTP API and health endpoint.
- Strict URL parsing and conservative heuristic risk scoring.
- Clear advice and explicit limitations.
- Automated tests.

## Phase 2: Threat intelligence
- Integrate reputable domain and URL reputation providers.
- Cache verdicts with timestamps and provider attribution.
- File hash and file reputation checks; never execute submitted files.
- Rate limiting, authentication, audit logging, abuse controls.

## Phase 3: AI Cyber Analyst
- Explain evidence, likely consequences, and incident-response steps in plain language.
- Separate verified indicators from heuristic signals and AI-generated hypotheses.
- Never label an unverified URL definitely safe or malicious.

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
