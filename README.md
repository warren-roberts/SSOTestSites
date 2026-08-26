# Microsoft Entra SSO Test-Site Lab

A local Docker Desktop lab containing six ASP.NET Core 10 applications for inspecting Microsoft Entra authentication and OAuth behavior.

> [!WARNING]
> This is a diagnostic lab, not a production authentication starter. It intentionally exposes detailed identity and protocol data to the local browser. Keep it bound to localhost, use disposable credentials, and never publish screenshots or issue reports containing tokens, cookies, tenant data, or SAML assertions.

This community project is not affiliated with or supported by Microsoft.

## Included flows

| URL | Site | Test |
|---|---|---|
| `https://localhost:5101` | OIDC Web | Authorization code + PKCE, ID token, cookie session |
| `https://localhost:5102` | SAML SP | SP-initiated SAML 2.0 Redirect/POST bindings |
| `https://localhost:5103` | Delegated OAuth | Authorization code, `User.Read`, Microsoft Graph `/me` |
| `https://localhost:5104` | Device Code | Public-client device authorization |
| `https://localhost:5105` | On-Behalf-Of | Web app → protected API → Microsoft Graph |
| `https://localhost:5106` | Client Credentials | App-only client → protected API |

The client-credentials site does not authenticate a user. Its action is deliberately labeled **Run app-only test**, and its diagnostics show an application principal.

## Prerequisites

- Windows with Docker Desktop running in Linux-container mode.
- [.NET SDK 10.0.301](https://dotnet.microsoft.com/download/dotnet/10.0). `global.json` allows later patches in the 10.0.3xx feature band.
- PowerShell 7.
- A Microsoft Entra workforce tenant and permission to create app registrations and app-role assignments.
- Microsoft Graph PowerShell module `Microsoft.Graph.Authentication` 2.35.0 or later.

Install the Graph module for the current user if needed:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -MinimumVersion 2.35.0
```

## Quick start

From the repository root:

```powershell
Copy-Item .env.example .env
./scripts/New-LocalHttpsCertificate.ps1
./scripts/Initialize-EntraLab.ps1
```

The provisioning script creates or updates seven tagged, single-tenant app registrations and writes identifiers and newly generated 30-day secrets directly to the gitignored `.env` file. It does not configure the SAML enterprise application or grant every tenant-specific consent. Review the script before running it in a tenant you do not control.

Complete the [SAML and consent steps](docs/entra-setup.md), then validate the configuration and start the lab:

```powershell
./scripts/Test-EntraConfiguration.ps1
docker compose config --quiet
docker compose up --build
```

Open one of the six localhost URLs above. The certificate is a development certificate trusted only on the machine where the setup script ran. Each numbered folder also has a Compose file for running that site independently. From a numbered folder, load the root configuration explicitly—for example:

```powershell
Set-Location 01-oidc-web
docker compose --env-file ../.env up --build
```

Stop and remove the containers when finished:

```powershell
docker compose down
```

## Diagnostics and data handling

By default, the UI shows claims, decoded token metadata, protocol events, request context, sanitized upstream responses, and sanitized exception chains. Set `DIAGNOSTICS_SHOW_SENSITIVE_DATA=true` in `.env` only when raw ID/access tokens, SAML XML, protocol bodies, or full stack traces are required.

Client secrets, private keys, cookie values, refresh tokens, authorization codes, and PKCE verifiers are never intentionally rendered or logged. Diagnostic snapshots are held in memory for 30 minutes, capped at 100 per container, associated with the initiating browser, and cleared when the container restarts.

The public ports are explicitly bound to `127.0.0.1`. Each container receives only the configuration values explicitly mapped for its flow; the entire `.env` file is never injected into a service. Do not change that binding or place a reverse proxy, tunnel, ingress, or port-forwarding service in front of this lab. Sensitive mode should be used only with a disposable local test session.

Device code flow deserves extra care: only enter a code that you requested from your own local instance and verify the browser prompt before approving it. [Microsoft documents device code as a flow that can be abused in phishing attacks](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows#device-code-flow) and recommends allowing it only where necessary.

## Repository map

```text
01-oidc-web/             OIDC web sign-in
02-saml-sp/              SAML service provider
03-delegated-oauth/      Delegated Graph call
04-device-code/          Device authorization
05-on-behalf-of/         Web frontend and protected API
06-client-credentials/   App-only frontend and protected API
shared/SsoLab.Core/      Shared diagnostics and Razor UI
tests/SsoLab.Tests/      Automated tests
docker/                  Shared multi-stage Dockerfile
scripts/                 Certificate, provisioning, and verification scripts
docs/                    Architecture, setup, troubleshooting, and release guidance
```

## Validation

```powershell
dotnet restore SSOTestSites.slnx --configfile NuGet.Config
dotnet build SSOTestSites.slnx -c Release --no-restore
dotnet test SSOTestSites.slnx -c Release --no-build
docker compose config --quiet
```

The GitHub Actions workflow runs restore, build, tests, and Compose configuration validation without real Entra credentials. Live sign-in, consent, SAML metadata, and tenant policy behavior require manual testing against your tenant.

## Documentation

- [Entra and SAML setup](docs/entra-setup.md)
- [Architecture and trust boundaries](docs/architecture.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Public release checklist](docs/public-release-checklist.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

The implemented and intentionally excluded flows follow [Microsoft's current MSAL flow guidance](https://learn.microsoft.com/en-us/entra/identity-platform/msal-authentication-flows). Implicit grant and Resource Owner Password Credentials are not implemented; Microsoft recommends authorization code with PKCE instead of implicit grant and deprecates ROPC. Integrated Windows Authentication is also excluded because it is device/domain-specific rather than a portable local Docker web flow.

## License

Licensed under the [MIT License](LICENSE).
