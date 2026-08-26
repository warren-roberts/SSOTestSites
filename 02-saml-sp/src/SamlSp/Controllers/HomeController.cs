using System.Security.Authentication;
using System.Text;
using System.Xml.Linq;
using ITfoxtec.Identity.Saml2;
using ITfoxtec.Identity.Saml2.MvcCore;
using ITfoxtec.Identity.Saml2.Schemas;
using Microsoft.AspNetCore.Mvc;
using SsoLab.Core.Diagnostics;

namespace SamlSp.Controllers;

public sealed class HomeController(Saml2Configuration configuration, IDiagnosticRecorder recorder) : Controller
{
    [HttpPost("/auth/start"), ValidateAntiForgeryToken]
    public IActionResult Start()
    {
        recorder.Begin(HttpContext, "SAML 2.0 SP-initiated SSO");
        recorder.Event(HttpContext, "AuthnRequest created", $"Issuer={configuration.Issuer}; destination={configuration.SingleSignOnDestination}; binding=HTTP-Redirect");
        var binding = new Saml2RedirectBinding();
        binding.SetRelayStateQuery(new Dictionary<string, string> { ["ReturnUrl"] = "/diagnostics" });
        return binding.Bind(new Saml2AuthnRequest(configuration)).ToActionResult();
    }

    [AcceptVerbs("GET", "POST"), Route("/saml/acs")]
    public async Task<IActionResult> AssertionConsumerService()
    {
        try
        {
            string? rawResponse = Request.HasFormContentType ? (await Request.ReadFormAsync())["SAMLResponse"].FirstOrDefault() : Request.Query["SAMLResponse"].FirstOrDefault();
            var xml = TryDecode(rawResponse);
            recorder.Event(HttpContext, "SAML Response received", xml ?? "SAMLResponse was present but could not be decoded for diagnostics.", sensitive: true);
            var request = Request.ToGenericHttpRequest(validate: true);
            var response = new Saml2AuthnResponse(configuration);
            request.Binding.ReadSamlResponse(request, response);
            if (response.Status != Saml2StatusCodes.Success) throw new AuthenticationException($"SAML Response status: {response.Status}");
            request.Binding.Unbind(request, response);
            recorder.Event(HttpContext, "SAML Response validated", $"Issuer={response.Issuer}; NameID={response.NameId?.Value}; SessionIndex={response.SessionIndex}");
            await response.CreateSessionAsync(HttpContext);
            var principal = response.ClaimsIdentity is null ? User : new System.Security.Claims.ClaimsPrincipal(response.ClaimsIdentity);
            recorder.AddToken(HttpContext, "SAML Response", "SAML 2.0 assertion", xml, true, "Signature, issuer, audience, status, and lifetime validated by ITfoxtec.Identity.Saml2.");
            recorder.Success(HttpContext, principal, "SAML authentication succeeded", new Dictionary<string, string>
            {
                ["Issuer"] = response.Issuer ?? string.Empty,
                ["NameID"] = response.NameId?.Value ?? string.Empty,
                ["Session index"] = response.SessionIndex ?? string.Empty,
                ["Binding"] = request.Binding.GetType().Name
            });
            return Redirect("/diagnostics");
        }
        catch (Exception exception)
        {
            var id = recorder.Failure(HttpContext, exception, "SAML response validation failed");
            return Redirect($"/auth/failure/{id}");
        }
    }

    [HttpGet("/saml/metadata")]
    public ContentResult Metadata()
    {
        var issuer = System.Security.SecurityElement.Escape(configuration.Issuer);
        const string acs = "https://localhost:5102/saml/acs";
        var metadata = $"""<?xml version="1.0" encoding="utf-8"?><EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{issuer}"><SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat><AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{acs}" index="0" isDefault="true"/></SPSSODescriptor></EntityDescriptor>""";
        return Content(metadata, "application/samlmetadata+xml", Encoding.UTF8);
    }

    [HttpGet("/signout")]
    public async Task<IActionResult> SignOutUser()
    {
        if (User.Identity?.IsAuthenticated != true) return Redirect("/");
        var binding = new Saml2PostBinding();
        var request = await new Saml2LogoutRequest(configuration, User).DeleteSession(HttpContext);
        return binding.Bind(request).ToActionResult();
    }

    private static string? TryDecode(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        try { return XDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(value))).ToString(); }
        catch (Exception) { return null; }
    }
}
