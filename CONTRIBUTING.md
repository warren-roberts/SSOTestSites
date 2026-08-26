# Contributing

Contributions are welcome through GitHub issues and pull requests. Keep changes focused on reproducible Microsoft Entra protocol testing and local diagnostic safety.

## Before opening an issue

Check [troubleshooting](docs/troubleshooting.md) and existing issues first. Never attach real tokens, cookies, authorization codes, PKCE values, client secrets, SAML assertions, `.env` contents, certificate files, tenant-specific screenshots, or full sensitive-mode diagnostics. Replace identifiers and personal data with clearly synthetic values.

Use the repository's private vulnerability reporting path for security issues as described in [SECURITY.md](SECURITY.md).

## Development checks

```powershell
dotnet restore SSOTestSites.slnx --configfile NuGet.Config
dotnet build SSOTestSites.slnx -c Release --no-restore
dotnet test SSOTestSites.slnx -c Release --no-build
Copy-Item .env.example .env
docker compose config --quiet
```

Do not commit the temporary `.env` file. Live Entra testing is optional for most changes, but protocol-specific changes should document which success and failure cases were exercised.

## Pull requests

- Add or update tests for behavior changes.
- Preserve warnings-as-errors, nullable analysis, bounded diagnostics, browser-session isolation, and default redaction.
- Keep public container ports bound to localhost and companion APIs internal to Compose.
- Map only flow-specific configuration into each container; never restore service-level injection of the entire `.env` file.
- Do not add credentials or tenant-specific identifiers to source, fixtures, logs, screenshots, or documentation.
- Update the README or flow documentation when configuration, routes, permissions, or operator steps change.
- Describe validation performed and any live-tenant testing that was intentionally omitted.
