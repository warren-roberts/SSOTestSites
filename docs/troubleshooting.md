# Troubleshooting

Start with the failing site's `/auth/failure/{id}` page and container logs. Keep sensitive mode off until sanitized diagnostics are insufficient.

## Docker or HTTPS does not start

Confirm Docker Desktop is running in Linux-container mode, ports 5101–5106 are unused, `.env` exists, and `.certs/localhost.pfx` exists. Recreate the local certificate when necessary:

```powershell
./scripts/New-LocalHttpsCertificate.ps1 -Force
docker compose up --build
```

If the browser still rejects the certificate, close all browser windows and run `dotnet dev-certs https --check --trust`. The generated certificate is only for localhost development and [must not be reused for production hosting](https://learn.microsoft.com/en-us/aspnet/core/security/docker-https).

## The landing page says configuration is incomplete

Run `./scripts/Test-EntraConfiguration.ps1` while connected to the same tenant named by `ENTRA_TENANT_ID`. It checks tenant identity, managed tags, registration existence, and required redirect URIs, then compares each protected API's token version against the `Entra__Audience` configured in `compose.yaml`, confirms the OBO API exposes and pre-authorizes `access_as_user`, and acquires a real app-only token to verify its audience and `Lab.Run` app role. Those pre-flight checks catch configuration mismatches that would otherwise appear only as a 401 after a full browser sign-in.

It still does not prove that delegated consent is granted, SAML metadata is correct, user assignment allows your test identity, or tenant Conditional Access permits the flow. Use `-SkipLiveTokenCheck` to skip the token request.

## OIDC callback or AADSTS50011 failure

Compare the failing site's exact HTTPS callback with the [redirect URI inventory](entra-setup.md#redirect-uri-inventory). Scheme, host, port, path, and trailing slash behavior must match the app registration. Do not replace `localhost` with a machine name or IP address.

## Consent or authorization failure

Review the app registration's API permissions and the tenant's user-consent policy. OBO needs the frontend's `access_as_user` permission and the API's delegated Microsoft Graph `User.Read` consent. Client credentials needs the `Lab.Run` application role assigned to the client service principal. After changing app roles or consent, acquire a new token rather than reusing an old browser session.

## SAML failure

Check that `SAML_IDP_METADATA_URL` is the App Federation Metadata URL from the intended enterprise application. Verify the Entity ID and ACS URL exactly, assign the test user/group, and confirm the response or assertion is signed. Metadata or signing-certificate rollover may require restarting the container so configuration is reloaded.

## Device code stays pending or is blocked

Use the verification URL and user code shown by the current local operation only. The operation can expire, be declined, be cancelled, or hit its polling bound. Tenant Conditional Access can block device code flow; [Microsoft recommends allowing this higher-risk flow only where necessary](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows#device-code-flow).

## Avoiding accidental disclosure

If sensitive diagnostics were enabled, close the browser tab, stop the container, and clear browser history before sharing any report. Rotate any credential that appeared outside the local lab. Create a minimal reproduction with synthetic claims and identifiers for public issues.
