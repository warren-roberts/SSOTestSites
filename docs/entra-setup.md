# Microsoft Entra setup

`scripts/Initialize-EntraLab.ps1` creates or updates seven single-tenant app registrations tagged `sso-test-sites-managed`. It configures redirect URIs, Graph `User.Read`, the OBO `access_as_user` scope, the app-only `Lab.Run` role, and 30-day secrets. It writes IDs and secret values directly to the gitignored `.env` file and never prints them.

The script refuses to modify an existing registration with the requested display name unless it already has the managed tag. Use a distinct `-NamePrefix` when names collide; do not tag an unrelated application merely to bypass this safeguard. `-WhatIf` shows proposed writes, but connecting to Microsoft Graph and reading registration state still occurs.

The script requests Microsoft Graph delegated permissions `Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, and `Directory.Read.All`. Run it using a tenant administrator account authorized for those operations.

`scripts/Test-EntraConfiguration.ps1` makes no changes to tenant state. It checks the connected tenant, managed tags, application identifiers, and required redirect URIs, and then runs a set of pre-flight checks that compare what Entra will issue against what the containers are configured to accept:

- Each protected API's `requestedAccessTokenVersion` is compared with the `Entra__Audience` value in `compose.yaml`. A v2 access token carries the resource's bare client ID as `aud`, so an `api://{clientId}` audience silently fails every request with `IDX10214`.
- The OBO API is checked for an enabled `access_as_user` scope and a matching pre-authorization entry for the OBO web client.
- An app-only access token is acquired for real using the client-credentials registration, then inspected to confirm its `aud` matches and that it carries the `Lab.Run` app role. That single request exercises the secret, the app-role assignment, and admin consent together.

The token request sends `CLIENT_CREDENTIALS_CLIENT_SECRET` to the Microsoft Entra token endpoint, which is the same thing the running lab does. The secret is never written to output, and only the Entra error code is reported on failure. Pass `-SkipLiveTokenCheck` to limit the script to Microsoft Graph reads.

It still cannot validate the interactive flows. User assignment, delegated consent, Conditional Access, device-code policy, and SAML metadata correctness all require signing in through a browser.

## Consent checks

In **Microsoft Entra admin center → App registrations → API permissions**:

1. Grant tenant admin consent for **SSO Lab - 05 OBO API** to use delegated Microsoft Graph `User.Read`.
2. Confirm **SSO Lab - 05 OBO Web** has delegated `access_as_user` permission for the OBO API.
3. Confirm **SSO Lab - 06 Client Credentials** has application permission `Lab.Run` for the Client Credentials API. The provisioning script assigns this app role to the service principal.
4. `User.Read` for the Delegated OAuth and Device Code registrations can be user-consented unless tenant policy requires admin consent.

Tenant policy may block device code entirely. Microsoft classifies it as a higher-risk authentication flow that should be allowed only where necessary; use a test identity and verify every browser prompt.

## Manual SAML enterprise application

SAML is configured as an Enterprise Application rather than one of the seven OAuth/OIDC app registrations.

1. Go to **Enterprise applications → New application → Create your own application**.
2. Name it `SSO Lab - 02 SAML SP` and choose **Integrate any other application you don't find in the gallery**.
3. Open **Single sign-on → SAML** and set:
   - Identifier (Entity ID): `https://localhost:5102/saml/metadata`
   - Reply URL (ACS): `https://localhost:5102/saml/acs`
   - Sign-on URL: `https://localhost:5102/`
   - Logout URL: `https://localhost:5102/signout`
4. Keep **Sign SAML response and assertion** enabled. The site downloads the Entra signing certificates from federation metadata and rejects responses with invalid signatures, issuer, audience, status, or lifetime.
5. Copy **App Federation Metadata Url** into `SAML_IDP_METADATA_URL` in `.env`.
6. Assign the intended test users or groups under **Users and groups**.

The site exposes SP metadata at `https://localhost:5102/saml/metadata`. AuthnRequests are unsigned; SAML Responses and assertions must be signed by Entra. Both SP-initiated and valid IdP-initiated responses can reach the ACS.

## Redirect URI inventory

| Registration | Redirect URI | Logout URL |
|---|---|---|
| 01 OIDC Web | `https://localhost:5101/signin-oidc` | `https://localhost:5101/signout-callback-oidc` |
| 03 Delegated OAuth | `https://localhost:5103/signin-oidc` | `https://localhost:5103/signout-callback-oidc` |
| 04 Device Code | `https://login.microsoftonline.com/common/oauth2/nativeclient` | n/a |
| 05 OBO Web | `https://localhost:5105/signin-oidc` | `https://localhost:5105/signout-callback-oidc` |

## Failure exercises

For a controlled diagnostic test, change only one setting at a time and restore it afterward:

- Change a callback path to produce `AADSTS50011` redirect mismatch.
- Use an invalid tenant or client ID.
- Rotate a secret in Entra without updating `.env`.
- Deny delegated consent.
- Remove `Lab.Run` from the app-only client.
- Remove `access_as_user` from the OBO web registration.
- Let a device code expire or decline it.
- Point SAML metadata at another tenant or change the Entity ID.

The failure page shows the exception chain, HTTP/protocol context, MSAL or AADSTS details when available, and the trace ID. Enable sensitive diagnostics only when raw protocol artifacts are required.

## Rotation and teardown

Run `scripts/Initialize-EntraLab.ps1 -RotateSecrets` to create new 30-day credentials and update `.env`. Old credentials are not automatically deleted, so remove expired or superseded credentials from each app registration after confirming the new stack works.

For teardown, delete the seven app registrations beginning with `SSO Lab -` and the `SSO Lab - 02 SAML SP` enterprise application. Delete `.env` and `.certs/localhost.pfx`; remove the trusted development certificate through `dotnet dev-certs https --clean` only if you intend to clear all ASP.NET development certificates on the machine.

## References

- [Microsoft identity-platform app registrations](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app)
- [Microsoft identity-platform authentication flows](https://learn.microsoft.com/en-us/entra/identity-platform/msal-authentication-flows)
- [Microsoft Entra SAML application configuration](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/add-application-portal-setup-sso)
- [Conditional Access authentication-flow controls](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows)
