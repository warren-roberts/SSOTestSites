# Public release checklist

Use this checklist before the first public push and before tagged releases.

## Local repository

- Confirm `.env`, `.certs/`, `bin/`, `obj/`, test results, coverage, logs, and IDE state are ignored.
- Inspect every staged file with `git diff --cached --stat` and `git diff --cached`.
- Verify `git status --short --ignored` shows local credentials and certificates only as ignored files.
- Search tracked text for tenant IDs, secrets, private keys, tokens, authorization codes, cookie values, personal data, and local absolute paths.
- Run the build, tests, and Compose validation commands from the README.
- Build all Compose images locally when Docker-related files or dependencies change.
- Test default diagnostics first; test sensitive mode only with disposable identities and do not retain its output.

## GitHub repository settings

- Create the repository as **public** only after the staged-file review passes.
- Keep the default branch protected and require the CI workflow for pull requests.
- Enable Dependabot alerts and security updates, secret scanning, and push protection where available.
- Enable private vulnerability reporting so `SECURITY.md` has a working private path.
- Review Actions permissions and keep the default workflow token read-only unless a workflow needs more.
- Add a trusted maintainer as a security contact or repository administrator.

## Tenant cleanup and ongoing maintenance

- Use short-lived credentials and rotate with `./scripts/Initialize-EntraLab.ps1 -RotateSecrets` only when intended.
- Remove superseded Entra credentials after verifying rotation.
- Periodically review the seven `sso-test-sites-managed` registrations, service principals, consents, and assignments.
- Delete unused lab registrations and the manual SAML enterprise application.
- Review Dependabot pull requests and current Microsoft identity-platform guidance before each release.

The CI workflow never receives real Entra credentials and therefore cannot validate live authentication, user assignment, consent, Conditional Access, secret expiry, or SAML metadata.
