# Architecture and trust boundaries

All public sites reference `shared/SsoLab.Core`, a Razor class library that supplies the landing page, diagnostic views, in-memory store, sanitization, token projection, exception projection, and health endpoints. Each public container owns its own store; there is no database, distributed cache, analytics, or durable log of protocol artifacts.

## Data flow

- **OIDC:** browser → Entra authorize endpoint → `/signin-oidc` → validated ID token → local cookie.
- **SAML:** browser → Entra SAML endpoint → HTTP POST `/saml/acs` → signature/assertion validation → local SAML cookie.
- **Delegated OAuth:** OIDC sign-in → MSAL delegated access token → Graph `/me`.
- **Device Code:** site creates operation → Entra device endpoint → user completes code in another browser context → bounded server polling → local cookie.
- **OBO:** web gets custom API token → OBO API validates it → API exchanges it for Graph `User.Read` token → Graph `/me`.
- **Client Credentials:** web's confidential client gets custom API app token → API validates audience and `Lab.Run` role. There is no user.

Companion APIs listen only on the Compose network. Public sites use TLS with the local development certificate and publish ports 5101–5106 explicitly on `127.0.0.1`. Health probes use internal HTTP on port 8080.

## Trust boundaries

The browser, each public site, each companion API, Microsoft Entra, and Microsoft Graph are separate trust boundaries. Tokens intended for a companion API are validated by that API before use. The OBO API exchanges the incoming delegated token for a new Graph token; it does not forward the API token to Graph. The app-only API requires both its audience and the `Lab.Run` application role.

Diagnostic identifiers are random and must also match a browser-session marker. They are not authorization credentials and must not be used as a substitute for authentication outside this localhost lab. Each container has an independent bounded store, so a snapshot identifier from one site cannot resolve in another.

The localhost TLS certificate protects browser-to-container traffic from casual local interception, but trusting a development certificate does not make this a production deployment. Anyone who can control the host, browser profile, Docker engine, or `.env` file is inside the lab's trust boundary.

## Secret handling

Compose reads interpolation values from `.env` and maps only the settings needed by each service; it does not inject the whole file into containers. Docker build contexts exclude `.env` and `.certs`. Source configuration contains only invalid placeholder GUIDs and `not-configured` values. The shared sanitizer permanently redacts names associated with client secrets, passwords, cookies, refresh tokens, authorization codes, PKCE verifiers, and private keys.

Sensitive mode relaxes display redaction for selected tokens and protocol payloads; it does not relax the permanent secret categories. Structured console logging is still subject to application and framework behavior, so logs must be treated as potentially sensitive and must not be attached to public issues without review.

## External references

- [Microsoft identity-platform OAuth 2.0 and OpenID Connect protocols](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols)
- [Microsoft Authentication Library flow guidance](https://learn.microsoft.com/en-us/entra/identity-platform/msal-authentication-flows)
- [ASP.NET Core HTTPS development certificates in Docker](https://learn.microsoft.com/en-us/aspnet/core/security/docker-https)
- [ITfoxtec Identity SAML2](https://github.com/ITfoxtec/ITfoxtec.Identity.Saml2)
