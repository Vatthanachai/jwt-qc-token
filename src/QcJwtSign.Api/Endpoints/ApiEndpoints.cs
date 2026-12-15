using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using QcJwtSign.Api.Data;
using QcJwtSign.Api.Services;

namespace QcJwtSign.Api.Endpoints;

public static class ApiEndpoints
{
    public sealed record CredentialsRequest(string Username, string Password);
    /// <summary>A single-use refresh token obtained from login or an earlier refresh.</summary>
    public sealed record RefreshRequest(string? RefreshToken);
    public sealed record VerifyRequest(string Token);
    public sealed record VerifyResponse(bool IsValid, string? Error, JsonElement? Header, JsonElement? Payload);
    /// <summary>Validation result for an encrypted token; claims are returned only after signature validation.</summary>
    public sealed record EncryptedVerifyResponse(bool IsValid, string? Error, IEnumerable<object>? Claims);
    /// <summary>A claim from a validated token.</summary>
    public sealed record ClaimResponse(string Type, string Value);
    /// <summary>The authenticated user's name and validated claims.</summary>
    public sealed record MeResponse(string? Name, IEnumerable<ClaimResponse> Claims);
    public sealed record SigningKeyDto(string Kid, string Algorithm, string Subject, string Issuer, string SerialNumber,
        DateTimeOffset NotBefore, DateTimeOffset NotAfter, bool IsActive, string VaultSecretName, string? VaultSecretVersion,
        DateTimeOffset CreatedAt, DateTimeOffset? RetiredAt);

    public static void MapApiEndpoints(this IEndpointRouteBuilder app)
    {
        var auth = app.MapGroup("/api/auth").WithTags("Auth");

        auth.MapPost("/register", async Task<Results<Created, Conflict<string>, ValidationProblem>> (
            CredentialsRequest req, AppDbContext db, IPasswordHasher<AppUser> hasher, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Username) || req.Password is not { Length: >= 8 })
                return TypedResults.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["password"] = ["Username is required and password must be at least 8 characters."]
                });

            if (await db.Users.AnyAsync(u => u.Username == req.Username, ct))
                return TypedResults.Conflict("Username already exists.");

            var user = new AppUser { Username = req.Username, PasswordHash = "" };
            user.PasswordHash = hasher.HashPassword(user, req.Password);
            db.Users.Add(user);
            await db.SaveChangesAsync(ct);
            return TypedResults.Created();
        }).WithSummary("Register a user");

        auth.MapPost("/token", async Task<Results<Ok<IssuedTokenResult>, UnauthorizedHttpResult>> (
            CredentialsRequest req, AppDbContext db, IPasswordHasher<AppUser> hasher, TokenService tokens,
            HttpContext http, CancellationToken ct) =>
        {
            PreventTokenCaching(http);
            var user = await db.Users.SingleOrDefaultAsync(u => u.Username == req.Username, ct);
            if (user is null || hasher.VerifyHashedPassword(user, user.PasswordHash, req.Password) == PasswordVerificationResult.Failed)
                return TypedResults.Unauthorized();

            return TypedResults.Ok(await tokens.IssueAsync(user, AccessTokenFormat.Signed, ct));
        }).WithSummary("Login and get an ML-DSA signed JWT");

        auth.MapPost("/token/jwe", async Task<Results<Ok<IssuedTokenResult>, UnauthorizedHttpResult>> (
            CredentialsRequest req, AppDbContext db, IPasswordHasher<AppUser> hasher, TokenService tokens,
            HttpContext http, CancellationToken ct) =>
        {
            PreventTokenCaching(http);
            var user = await AuthenticateAsync(req, db, hasher, ct);
            if (user is null) return TypedResults.Unauthorized();
            return TypedResults.Ok(await tokens.IssueAsync(user, AccessTokenFormat.Jwe, ct));
        }).WithSummary("Login and issue an ML-DSA signed JWT encrypted as JWE for the local recipient");

        auth.MapPost("/token/pqc", async Task<Results<Ok<IssuedTokenResult>, UnauthorizedHttpResult>> (
            CredentialsRequest req, AppDbContext db, IPasswordHasher<AppUser> hasher, TokenService tokens,
            HttpContext http, CancellationToken ct) =>
        {
            PreventTokenCaching(http);
            var user = await AuthenticateAsync(req, db, hasher, ct);
            if (user is null) return TypedResults.Unauthorized();
            return TypedResults.Ok(await tokens.IssueAsync(user, AccessTokenFormat.Pqc, ct));
        }).WithSummary("Login and issue an ML-DSA signed JWT in a non-standard ML-KEM encrypted POC envelope");

        auth.MapPost("/refresh", async Task<Results<Ok<IssuedTokenResult>, UnauthorizedHttpResult>> (
            RefreshRequest req, TokenService tokens, HttpContext http, CancellationToken ct) =>
        {
            PreventTokenCaching(http);
            var result = await tokens.RefreshAsync(req.RefreshToken, ct);
            return result is null ? TypedResults.Unauthorized() : TypedResults.Ok(result);
        }).WithSummary("Rotate a refresh token and issue a new access token in the original format")
          .WithDescription("Refresh tokens are single-use. Reusing one revokes its entire refresh session.")
          .Produces(StatusCodes.Status401Unauthorized);

        auth.MapGet("/me", (ClaimsPrincipal user) => TypedResults.Ok(new
        {
            name = user.Identity?.Name,
            claims = user.Claims.Select(c => new { c.Type, c.Value })
        })).RequireAuthorization().WithSummary("Protected endpoint: returns claims from the validated PQC JWT");

        auth.MapGet("/me/encrypted", (ClaimsPrincipal user, CancellationToken ct) =>
            TypedResults.Ok(new MeResponse(user.Identity?.Name,
                user.Claims.Select(c => new ClaimResponse(c.Type, c.Value)).ToArray())))
            .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = EncryptedBearerHandler.SchemeName })
            .Produces<MeResponse>()
            .Produces(StatusCodes.Status401Unauthorized)
            .WithSummary("Return claims after decrypting and validating an encrypted bearer token")
            .WithDescription("Accepts the local JWE or ML-KEM POC envelope. Signed-only tokens are not accepted.");

        var tokensGroup = app.MapGroup("/api/tokens").WithTags("Tokens");

        tokensGroup.MapPost("/verify", async (VerifyRequest req, IOptionsMonitor<JwtBearerOptions> jwt) =>
        {
            var parameters = jwt.Get(JwtBearerDefaults.AuthenticationScheme).TokenValidationParameters;
            var result = await TokenService.ValidateAsync(req.Token, parameters);
            return TypedResults.Ok(new VerifyResponse(
                result.IsValid,
                result.Exception?.Message,
                DecodeSegment(req.Token, 0),
                DecodeSegment(req.Token, 1)));
        }).WithSummary("Validate any JWT against the published ML-DSA keys");

        tokensGroup.MapPost("/verify/jwe", async (VerifyRequest req, EncryptedTokenValidator validator, CancellationToken ct) =>
        {
            var identity = await validator.ValidateJweAsync(req.Token, ct);
            return TypedResults.Ok(identity is null
                ? new EncryptedVerifyResponse(false, "Invalid encrypted token.", null)
                : ValidEncryptedResponse(identity));
        }).WithSummary("Decrypt local JWE and validate its inner ML-DSA signature and claims");

        tokensGroup.MapPost("/verify/pqc", async (VerifyRequest req, EncryptedTokenValidator validator, CancellationToken ct) =>
        {
            var identity = await validator.ValidatePqcAsync(req.Token, ct);
            return TypedResults.Ok(identity is null
                ? new EncryptedVerifyResponse(false, "Invalid encrypted token.", null)
                : ValidEncryptedResponse(identity));
        }).WithSummary("Decrypt local ML-KEM POC envelope and validate its inner ML-DSA signature and claims");

        tokensGroup.MapGet("/issued", async (AppDbContext db, CancellationToken ct, int take = 50) =>
            TypedResults.Ok(await db.IssuedTokens.AsNoTracking().OrderByDescending(t => t.IssuedAt).Take(take).ToListAsync(ct)))
            .RequireAuthorization().WithSummary("Audit log of issued tokens (PostgreSQL)");

        var certs = app.MapGroup("/api/certificates").WithTags("Certificates");

        certs.MapGet("/", async (AppDbContext db, CancellationToken ct) =>
            TypedResults.Ok(await db.SigningKeys.AsNoTracking().OrderByDescending(k => k.CreatedAt)
                .Select(k => new SigningKeyDto(k.Kid, k.Algorithm, k.Subject, k.Issuer, k.SerialNumber, k.NotBefore, k.NotAfter,
                    k.IsActive, k.VaultSecretName, k.VaultSecretVersion, k.CreatedAt, k.RetiredAt))
                .ToListAsync(ct)))
            .WithSummary("List PQC signing certificates");

        certs.MapPost("/rotate", async (SigningKeyService keys, CancellationToken ct) =>
        {
            var k = await keys.RotateAsync(ct);
            return TypedResults.Ok(new SigningKeyDto(k.Kid, k.Algorithm, k.Subject, k.Issuer, k.SerialNumber, k.NotBefore, k.NotAfter,
                k.IsActive, k.VaultSecretName, k.VaultSecretVersion, k.CreatedAt, k.RetiredAt));
        }).RequireAuthorization(p => p.RequireRole("admin"))
          .WithSummary("Issue a new ML-DSA signing certificate (admin). Old keys stay valid for verification.");

        certs.MapGet("/root-ca.pem", (SigningKeyService keys) =>
            TypedResults.Text(keys.RootCa.ExportCertificatePem(), "application/x-pem-file"))
            .WithSummary("Download the ML-DSA root CA certificate (public)");

        certs.MapGet("/{kid}.pem", async Task<Results<ContentHttpResult, NotFound>> (string kid, AppDbContext db, CancellationToken ct) =>
        {
            var key = await db.SigningKeys.AsNoTracking().SingleOrDefaultAsync(k => k.Kid == kid, ct);
            return key is null ? TypedResults.NotFound() : TypedResults.Text(key.CertificatePem, "application/x-pem-file");
        }).WithSummary("Download a signing certificate (public) by kid");

        app.MapGet("/.well-known/jwks.json", (SigningKeyService keys) =>
        {
            // ML-DSA keys are published as "AKP" (Algorithm Key Pair) JWKs, see draft-ietf-cose-dilithium.
            var jwks = keys.ValidationKeys.Select(x509Key =>
            {
                using var mlDsa = x509Key.Certificate.GetMLDsaPublicKey()!;
                var jwk = JsonWebKeyConverter.ConvertFromMlDsaSecurityKey(new MlDsaSecurityKey(mlDsa) { KeyId = x509Key.KeyId });
                return new
                {
                    kty = jwk.Kty,
                    alg = jwk.Alg,
                    use = JsonWebKeyUseNames.Sig,
                    kid = jwk.Kid,
                    pub = jwk.Pub,
                    x5c = new[] { Convert.ToBase64String(x509Key.Certificate.RawData), Convert.ToBase64String(keys.RootCa.RawData) }
                };
            }).ToList();
            return TypedResults.Ok(new { keys = jwks });
        }).WithTags("Discovery").WithSummary("JWKS with ML-DSA public keys (kty = AKP)");
    }

    private static async Task<AppUser?> AuthenticateAsync(
        CredentialsRequest req, AppDbContext db, IPasswordHasher<AppUser> hasher, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrEmpty(req.Password))
            return null;
        var user = await db.Users.SingleOrDefaultAsync(u => u.Username == req.Username, ct);
        return user is not null && hasher.VerifyHashedPassword(user, user.PasswordHash, req.Password) != PasswordVerificationResult.Failed
            ? user : null;
    }

    private static void PreventTokenCaching(HttpContext http)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers.Pragma = "no-cache";
    }

    private static EncryptedVerifyResponse ValidEncryptedResponse(ClaimsIdentity identity) =>
        new(true, null, identity.Claims.Select(c => (object)new { c.Type, c.Value }).ToArray());

    private static JsonElement? DecodeSegment(string token, int index)
    {
        var parts = token.Split('.');
        if (parts.Length != 3)
            return null;
        try
        {
            return JsonSerializer.Deserialize<JsonElement>(Base64UrlEncoder.DecodeBytes(parts[index]));
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException)
        {
            return null;
        }
    }
}
