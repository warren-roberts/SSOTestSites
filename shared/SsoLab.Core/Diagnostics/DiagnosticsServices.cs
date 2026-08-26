using System.Collections.Concurrent;
using System.Diagnostics;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace SsoLab.Core.Diagnostics;

public sealed class DiagnosticOptions
{
    public bool ShowSensitiveData { get; set; }
    public int RetentionMinutes { get; set; } = 30;
    public int MaximumSnapshots { get; set; } = 100;
}

public interface IDiagnosticSanitizer
{
    string Sanitize(string name, string? value, bool sensitive = false);
    FailureDetail FromException(Exception exception);
}

public sealed class DiagnosticSanitizer(IOptions<DiagnosticOptions> options) : IDiagnosticSanitizer
{
    private static readonly string[] NeverReveal = ["secret", "password", "cookie", "refresh_token", "authorization_code", "code_verifier", "private_key"];
    private readonly DiagnosticOptions _options = options.Value;

    public string Sanitize(string name, string? value, bool sensitive = false)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        if (NeverReveal.Any(x => name.Contains(x, StringComparison.OrdinalIgnoreCase))) return "[REDACTED]";
        if (sensitive && !_options.ShowSensitiveData) return $"[REDACTED sha256:{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)))[..12]}]";
        return value.Length > 16_384 ? value[..16_384] + "… [truncated]" : value;
    }

    public FailureDetail FromException(Exception exception)
    {
        var inner = new List<FailureDetail>();
        if (exception.InnerException is not null) inner.Add(FromException(exception.InnerException));
        if (exception is AggregateException aggregate)
            inner.AddRange(aggregate.InnerExceptions.Skip(1).Select(FromException));
        return new FailureDetail(
            exception.GetType().FullName ?? exception.GetType().Name,
            Sanitize("exception_message", exception.Message),
            exception.Source,
            exception.HResult,
            _options.ShowSensitiveData ? exception.StackTrace : "[Enable Diagnostics__ShowSensitiveData for stack trace]",
            inner);
    }
}

public interface IDiagnosticRecorder
{
    AuthDiagnosticSnapshot Begin(HttpContext context, string protocol);
    AuthDiagnosticSnapshot? Latest(HttpContext context);
    AuthDiagnosticSnapshot? Get(HttpContext context, string id);
    void Event(HttpContext context, string name, string detail, bool sensitive = false);
    void AddToken(HttpContext context, string name, string kind, string? token, bool validated, string note);
    void Success(HttpContext context, ClaimsPrincipal? principal, string outcome, IReadOnlyDictionary<string, string>? properties = null);
    string Failure(HttpContext context, Exception exception, string? outcome = null);
}

public sealed class InMemoryDiagnosticRecorder(
    IOptions<DiagnosticOptions> options,
    IDiagnosticSanitizer sanitizer) : IDiagnosticRecorder
{
    private readonly DiagnosticOptions _options = options.Value;
    private readonly ConcurrentDictionary<string, AuthDiagnosticSnapshot> _snapshots = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _latestByBrowser = new(StringComparer.Ordinal);

    public AuthDiagnosticSnapshot Begin(HttpContext context, string protocol)
    {
        Cleanup();
        var browser = GetBrowserSession(context);
        var snapshot = new AuthDiagnosticSnapshot
        {
            Id = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant(),
            BrowserSessionId = browser,
            Protocol = protocol,
            TraceId = Activity.Current?.TraceId.ToString() ?? context.TraceIdentifier,
            StartedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };
        CaptureRequest(context, snapshot);
        snapshot.Events.Add(new ProtocolEvent(DateTimeOffset.UtcNow, "Flow started", $"{protocol} initiated by the browser."));
        _snapshots[snapshot.Id] = snapshot;
        _latestByBrowser[browser] = snapshot.Id;
        Trim();
        return snapshot;
    }

    public AuthDiagnosticSnapshot? Latest(HttpContext context)
    {
        var browser = GetBrowserSession(context);
        return _latestByBrowser.TryGetValue(browser, out var id) ? Get(context, id) : null;
    }

    public AuthDiagnosticSnapshot? Get(HttpContext context, string id)
    {
        if (!_snapshots.TryGetValue(id, out var snapshot)) return null;
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(snapshot.BrowserSessionId),
            Encoding.UTF8.GetBytes(GetBrowserSession(context))) ? snapshot : null;
    }

    public void Event(HttpContext context, string name, string detail, bool sensitive = false)
    {
        var snapshot = Latest(context) ?? Begin(context, "Unclassified authentication");
        snapshot.Events.Add(new ProtocolEvent(DateTimeOffset.UtcNow, name, sanitizer.Sanitize(name, detail, sensitive), sensitive));
        snapshot.UpdatedAt = DateTimeOffset.UtcNow;
    }

    public void AddToken(HttpContext context, string name, string kind, string? token, bool validated, string note)
    {
        if (string.IsNullOrWhiteSpace(token)) return;
        var snapshot = Latest(context) ?? Begin(context, kind);
        snapshot.Tokens.Add(TokenInspector.Inspect(name, kind, token, validated, note, sanitizer));
        snapshot.UpdatedAt = DateTimeOffset.UtcNow;
    }

    public void Success(HttpContext context, ClaimsPrincipal? principal, string outcome, IReadOnlyDictionary<string, string>? properties = null)
    {
        var snapshot = Latest(context) ?? Begin(context, "Authentication");
        snapshot.Succeeded = true;
        snapshot.Outcome = outcome;
        snapshot.Claims.Clear();
        if (principal is not null) snapshot.Claims.AddRange(ClaimsProjection.FromPrincipal(principal));
        if (properties is not null)
            foreach (var item in properties) snapshot.Properties[item.Key] = sanitizer.Sanitize(item.Key, item.Value, IsSensitiveName(item.Key));
        snapshot.Events.Add(new ProtocolEvent(DateTimeOffset.UtcNow, "Flow completed", outcome));
        snapshot.UpdatedAt = DateTimeOffset.UtcNow;
    }

    public string Failure(HttpContext context, Exception exception, string? outcome = null)
    {
        var snapshot = Latest(context) ?? Begin(context, "Authentication failure");
        snapshot.Succeeded = false;
        snapshot.Outcome = outcome ?? exception.Message;
        snapshot.Failure = sanitizer.FromException(exception);
        snapshot.Events.Add(new ProtocolEvent(DateTimeOffset.UtcNow, "Flow failed", sanitizer.Sanitize("failure", exception.Message)));
        snapshot.UpdatedAt = DateTimeOffset.UtcNow;
        return snapshot.Id;
    }

    private static bool IsSensitiveName(string name) => name.Contains("token", StringComparison.OrdinalIgnoreCase) || name.Contains("assertion", StringComparison.OrdinalIgnoreCase);

    private static string GetBrowserSession(HttpContext context)
    {
        const string cookieName = "sso_lab_browser";
        if (context.Items.TryGetValue(cookieName, out var current) && current is string itemValue) return itemValue;
        if (context.Request.Cookies.TryGetValue(cookieName, out var value) && value.Length == 48)
        {
            context.Items[cookieName] = value;
            return value;
        }
        var generated = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        context.Items[cookieName] = generated;
        context.Response.Cookies.Append(cookieName, generated, new CookieOptions
        {
            HttpOnly = true,
            IsEssential = true,
            Secure = context.Request.IsHttps,
            SameSite = SameSiteMode.Lax,
            MaxAge = TimeSpan.FromHours(8)
        });
        return generated;
    }

    private void CaptureRequest(HttpContext context, AuthDiagnosticSnapshot snapshot)
    {
        snapshot.RequestContext["Method"] = context.Request.Method;
        snapshot.RequestContext["Scheme"] = context.Request.Scheme;
        snapshot.RequestContext["Host"] = context.Request.Host.Value ?? string.Empty;
        snapshot.RequestContext["Path"] = context.Request.Path;
        snapshot.RequestContext["Remote IP"] = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        snapshot.RequestContext["User-Agent"] = sanitizer.Sanitize("User-Agent", context.Request.Headers.UserAgent.ToString());
        snapshot.RequestContext["Cookie names"] = string.Join(", ", context.Request.Cookies.Keys.OrderBy(x => x));
        foreach (var header in context.Request.Headers.Where(h => h.Key.StartsWith("X-", StringComparison.OrdinalIgnoreCase)))
            snapshot.RequestContext[$"Header: {header.Key}"] = sanitizer.Sanitize(header.Key, header.Value.ToString(), IsSensitiveName(header.Key));
    }

    private void Cleanup()
    {
        var cutoff = DateTimeOffset.UtcNow.AddMinutes(-_options.RetentionMinutes);
        foreach (var pair in _snapshots.Where(x => x.Value.UpdatedAt < cutoff))
            _snapshots.TryRemove(pair.Key, out _);
    }

    private void Trim()
    {
        var excess = _snapshots.Count - _options.MaximumSnapshots;
        if (excess <= 0) return;
        foreach (var item in _snapshots.Values.OrderBy(x => x.UpdatedAt).Take(excess)) _snapshots.TryRemove(item.Id, out _);
    }
}

public static class TokenInspector
{
    public static TokenArtifact Inspect(string name, string kind, string token, bool validated, string note, IDiagnosticSanitizer sanitizer)
    {
        var display = sanitizer.Sanitize(name, token, sensitive: true);
        try
        {
            var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token);
            var header = jwt.Header.ToDictionary(x => x.Key, x => JsonSerializer.Serialize(x.Value), StringComparer.OrdinalIgnoreCase);
            var payload = jwt.Payload.ToDictionary(x => x.Key, x => sanitizer.Sanitize(x.Key, JsonSerializer.Serialize(x.Value)), StringComparer.OrdinalIgnoreCase);
            return new TokenArtifact(name, kind, display, jwt.Issuer, jwt.Audiences.ToArray(),
                jwt.ValidFrom == DateTime.MinValue ? null : new DateTimeOffset(jwt.ValidFrom, TimeSpan.Zero),
                jwt.ValidTo == DateTime.MinValue ? null : new DateTimeOffset(jwt.ValidTo, TimeSpan.Zero),
                header, payload, validated, note);
        }
        catch (Exception)
        {
            return new TokenArtifact(name, kind, display, null, [], null, null,
                new Dictionary<string, string>(), new Dictionary<string, string>(), validated,
                note + " Token is opaque or not a JWT; no structural assumptions were made.");
        }
    }
}
