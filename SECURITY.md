# Security policy

## Scope

This repository is an intentionally verbose, localhost-only authentication diagnostic lab. It is not supported for production use, internet exposure, shared hosting, or use with long-lived credentials. Security fixes are made on the default branch; no older release line is currently maintained.

## Reporting a vulnerability

Use GitHub's **Report a vulnerability** feature when private vulnerability reporting is enabled for the repository. If it is not enabled, open a minimal issue asking the maintainers for a private contact method. Do not include exploit details, tenant identifiers, tokens, cookies, SAML assertions, secrets, certificate material, screenshots, or logs in a public issue.

Include the affected flow, a concise impact statement, reproduction conditions using synthetic data, and the version or commit tested. This is a community project and no response-time guarantee is offered.

If a real credential or token is exposed, revoke or rotate it in Microsoft Entra immediately and remove it from local/browser history. Deleting a GitHub issue or commit is not sufficient remediation for an exposed secret.

## Safe operation

- Leave all published Compose ports bound to `127.0.0.1`.
- Do not put the lab behind a tunnel, reverse proxy, ingress, or public load balancer.
- Use a dedicated test tenant or disposable test registrations where practical.
- Keep `DIAGNOSTICS_SHOW_SENSITIVE_DATA=false` unless raw protocol material is essential.
- Stop the containers and close diagnostic browser tabs after testing.
- Never paste diagnostic output into a public issue without reducing it to synthetic data.

Vulnerabilities in Microsoft Entra, Microsoft Identity libraries, ITfoxtec Identity SAML2, Docker, or .NET should also be reported through the affected upstream project's security process.
