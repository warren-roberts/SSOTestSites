using System.Security.Claims;

namespace SsoLab.Core.Diagnostics;

public sealed record ProtocolEvent(DateTimeOffset Timestamp, string Name, string Detail, bool Sensitive = false);

public sealed record ClaimDetail(string Type, string Value, string Issuer, string OriginalIssuer, string ValueType);

public sealed record TokenArtifact(
    string Name,
    string Kind,
    string DisplayValue,
    string? Issuer,
    IReadOnlyList<string> Audiences,
    DateTimeOffset? ValidFrom,
    DateTimeOffset? ValidTo,
    IReadOnlyDictionary<string, string> Header,
    IReadOnlyDictionary<string, string> Payload,
    bool IsValidated,
    string ValidationNote);

public sealed record FailureDetail(
    string Type,
    string Message,
    string? Source,
    int HResult,
    string? StackTrace,
    IReadOnlyList<FailureDetail> InnerFailures);

public sealed class AuthDiagnosticSnapshot
{
    public required string Id { get; init; }
    public required string BrowserSessionId { get; init; }
    public required string Protocol { get; init; }
    public required string TraceId { get; init; }
    public required DateTimeOffset StartedAt { get; init; }
    public DateTimeOffset UpdatedAt { get; set; }
    public bool Succeeded { get; set; }
    public string Outcome { get; set; } = "In progress";
    public List<ProtocolEvent> Events { get; } = [];
    public List<ClaimDetail> Claims { get; } = [];
    public List<TokenArtifact> Tokens { get; } = [];
    public Dictionary<string, string> RequestContext { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> Properties { get; } = new(StringComparer.OrdinalIgnoreCase);
    public FailureDetail? Failure { get; set; }
}

public sealed class LabSiteOptions
{
    public string Title { get; set; } = "SSO Test Site";
    public string Protocol { get; set; } = "Authentication";
    public string Description { get; set; } = "Inspect a Microsoft Entra authentication flow.";
    public string PrimaryButton { get; set; } = "Start test";
    public string StartPath { get; set; } = "/auth/start";
    public string Accent { get; set; } = "#5eead4";
    public List<string> ConfigurationChecklist { get; set; } = [];
}

public static class ClaimsProjection
{
    public static IEnumerable<ClaimDetail> FromPrincipal(ClaimsPrincipal principal) =>
        principal.Claims.OrderBy(c => c.Type, StringComparer.OrdinalIgnoreCase)
            .Select(c => new ClaimDetail(c.Type, c.Value, c.Issuer, c.OriginalIssuer, c.ValueType));
}
