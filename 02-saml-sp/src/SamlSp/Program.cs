using System.Security.Cryptography.X509Certificates;
using System.ServiceModel.Security;
using ITfoxtec.Identity.Saml2;
using ITfoxtec.Identity.Saml2.MvcCore;
using ITfoxtec.Identity.Saml2.MvcCore.Configuration;
using ITfoxtec.Identity.Saml2.Schemas.Metadata;
using ITfoxtec.Identity.Saml2.Util;
using SsoLab.Core.Diagnostics;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSsoLab(builder.Configuration, options =>
{
    options.Title = "SAML 2.0 Service Provider";
    options.Protocol = "SAML 2.0 · HTTP Redirect + POST bindings";
    options.Description = "Issue an SP-initiated AuthnRequest to Microsoft Entra, validate the signed SAML Response, and inspect assertions, attributes, and session data.";
    options.PrimaryButton = "Sign in with SAML";
    options.Accent = "#fb7185";
    options.ConfigurationChecklist =
    [
        "Create a non-gallery Entra enterprise application and assign your test user.",
        "Set Identifier to https://localhost:5102/saml/metadata and Reply URL to https://localhost:5102/saml/acs.",
        "Set SAML_IDP_METADATA_URL in .env to the enterprise application's App Federation Metadata URL."
    ];
});
builder.Services.AddHttpClient();
builder.Services.AddSingleton(sp => BuildSamlConfiguration(sp, builder.Configuration));
builder.Services.AddSaml2(slidingExpiration: true);

var app = builder.Build();
if (!app.Environment.IsDevelopment()) app.UseExceptionHandler("/auth/unhandled");
app.UseHsts();
app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();
app.UseSaml2();
app.UseAuthorization();
app.MapHealthChecks("/health/live");
app.MapHealthChecks("/health/ready");
app.MapControllers();
app.MapControllerRoute("default", "{controller=Lab}/{action=Index}/{id?}");
app.Run();

static Saml2Configuration BuildSamlConfiguration(IServiceProvider services, IConfiguration configuration)
{
    var issuer = configuration["Saml2:Issuer"] ?? "https://localhost:5102/saml/metadata";
    var metadataUrl = configuration["Saml2:IdPMetadata"];
    if (string.IsNullOrWhiteSpace(metadataUrl) || metadataUrl.Contains("not-configured", StringComparison.OrdinalIgnoreCase))
        throw new InvalidOperationException("Saml2:IdPMetadata is not configured. Set SAML_IDP_METADATA_URL in .env.");

    var saml = new Saml2Configuration { Issuer = issuer, SignAuthnRequest = false };
    // Entra's SAML token-signing certificate is self-signed and carries no CRL/OCSP endpoint, which
    // is normal for federation: trust is anchored in the metadata document fetched over HTTPS below,
    // not in a PKI chain. The library defaults (ChainTrust + Online revocation) therefore reject every
    // Entra response with "Invalid X509 certificate chain ... Chain Status:'self-signed certificate'".
    // Signature validation itself is unaffected - responses must still be signed by one of the exact
    // certificates pinned into SignatureValidationCertificates.
    saml.CertificateValidationMode = X509CertificateValidationMode.None;
    saml.RevocationMode = X509RevocationMode.NoCheck;
    saml.AllowedAudienceUris.Add(issuer);
    var descriptor = new EntityDescriptor();
    descriptor.ReadIdPSsoDescriptorFromUrlAsync(services.GetRequiredService<IHttpClientFactory>(), new Uri(metadataUrl)).GetAwaiter().GetResult();
    var idp = descriptor.IdPSsoDescriptor ?? throw new InvalidOperationException("The metadata document did not contain an IdP SSO descriptor.");
    saml.AllowedIssuer = descriptor.EntityId;
    saml.SingleSignOnDestination = idp.SingleSignOnServices.First().Location;
    saml.SingleLogoutDestination = idp.SingleLogoutServices.FirstOrDefault()?.Location;
    foreach (var certificate in idp.SigningCertificates.Where(c => c.IsValidLocalTime())) saml.SignatureValidationCertificates.Add(certificate);
    if (saml.SignatureValidationCertificates.Count == 0) throw new InvalidOperationException("The Entra metadata contained no currently valid SAML signing certificate.");
    return saml;
}

public partial class Program;
