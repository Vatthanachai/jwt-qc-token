using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using QcJwtSign.Api.Data;

namespace QcJwtSign.Api.Services;

/// <summary>Issued access token and single-use refresh token.</summary>
public sealed record IssuedTokenResult(string AccessToken, string TokenType, int ExpiresIn, string Alg, string Kid,
    int TokenLength, int SignatureLength, string RefreshToken, DateTimeOffset RefreshExpiresAt);

public sealed class TokenService(
    SigningKeyService keys, TokenEncryptionService encryption, AppDbContext db,
    IOptions<PqcJwtOptions> options, ILogger<TokenService> logger)
{
    private static readonly JsonWebTokenHandler Handler = new() { SetDefaultTimesOnTokenCreation = false };

    public async Task<IssuedTokenResult> IssueAsync(AppUser user, AccessTokenFormat format, CancellationToken ct)
    {
        var o = options.Value;
        if (o.RefreshTokenLifetimeDays <= 0)
            throw new InvalidOperationException("RefreshTokenLifetimeDays must be positive.");

        var now = DateTimeOffset.UtcNow;
        // PostgreSQL timestamps retain microseconds, not individual .NET ticks.
        now = now.AddTicks(-(now.Ticks % 10));
        var session = new RefreshSession
        {
            UserId = user.Id,
            Format = format,
            CreatedAt = now,
            ExpiresAt = now.AddDays(o.RefreshTokenLifetimeDays)
        };
        var access = await CreateAccessTokenAsync(user, format, ct);
        var refresh = CreateRefreshToken(session.Id, now);
        db.RefreshSessions.Add(session);
        db.RefreshTokens.Add(refresh.Entity);
        await db.SaveChangesAsync(ct);
        return ToIssuedResult(access, refresh.Value, session.ExpiresAt);
    }

    public async Task<IssuedTokenResult?> RefreshAsync(string? refreshToken, CancellationToken ct)
    {
        if (!IsValidRefreshTokenFormat(refreshToken))
        {
            logger.LogWarning("Refresh token has an invalid format.");
            return null;
        }

        var hash = HashRefreshToken(refreshToken!);
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var sessionId = await db.RefreshTokens.AsNoTracking().Where(t => t.Hash == hash)
            .Select(t => (Guid?)t.SessionId).SingleOrDefaultAsync(ct);
        if (sessionId is null)
        {
            logger.LogWarning("Refresh token was not found.");
            return null;
        }

        var sessions = await db.RefreshSessions
            .FromSqlInterpolated($"SELECT * FROM refresh_sessions WHERE \"Id\" = {sessionId.Value} FOR UPDATE")
            .ToListAsync(ct);
        var session = sessions.SingleOrDefault();
        var now = DateTimeOffset.UtcNow;
        if (session is null || session.RevokedAt is not null || session.ExpiresAt <= now)
        {
            logger.LogWarning("Refresh session is unavailable, revoked, or expired.");
            return null;
        }

        var previous = await db.RefreshTokens.SingleAsync(t => t.Hash == hash && t.SessionId == session.Id, ct);
        if (previous.UsedAt is not null)
        {
            session.RevokedAt = now;
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            logger.LogWarning("Refresh token replay detected; refresh session revoked.");
            return null;
        }

        var user = await db.Users.SingleAsync(u => u.Id == session.UserId, ct);
        previous.UsedAt = now;
        var access = await CreateAccessTokenAsync(user, session.Format, ct);
        var refresh = CreateRefreshToken(session.Id, now);
        db.RefreshTokens.Add(refresh.Entity);
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return ToIssuedResult(access, refresh.Value, session.ExpiresAt);
    }

    private async Task<AccessTokenResult> CreateAccessTokenAsync(AppUser user, AccessTokenFormat format, CancellationToken ct)
    {
        var o = options.Value;
        var active = keys.Active;
        var now = DateTimeOffset.UtcNow;
        var expires = now.AddMinutes(o.TokenLifetimeMinutes);
        var jti = Guid.CreateVersion7().ToString();

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new(JwtRegisteredClaimNames.UniqueName, user.Username),
            new(JwtRegisteredClaimNames.Jti, jti)
        };
        claims.AddRange(user.Roles.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(r => new Claim("role", r.Trim())));

        var token = Handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = o.Issuer,
            Audience = o.Audience,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = expires.UtcDateTime,
            Subject = new ClaimsIdentity(claims),
            SigningCredentials = new SigningCredentials(active.SecurityKey, active.Algorithm),
            AdditionalHeaderClaims = new Dictionary<string, object> { ["x5t#S256"] = active.Kid }
        });

        var (protectedToken, tokenType) = await ProtectAsync(token, format, ct);
        db.IssuedTokens.Add(new IssuedToken
        {
            Jti = jti,
            Username = user.Username,
            Kid = active.Kid,
            Algorithm = active.Algorithm,
            TokenLength = protectedToken.Length,
            IssuedAt = now,
            ExpiresAt = expires
        });
        var signatureLength = Base64UrlEncoder.DecodeBytes(token[(token.LastIndexOf('.') + 1)..]).Length;
        return new AccessTokenResult(protectedToken, tokenType, o.TokenLifetimeMinutes * 60,
            active.Algorithm, active.Kid, protectedToken.Length, signatureLength);
    }

    private async Task<(string Token, string TokenType)> ProtectAsync(string token, AccessTokenFormat format, CancellationToken ct)
    {
        switch (format)
        {
            case AccessTokenFormat.Signed:
                return (token, "Bearer");
            case AccessTokenFormat.Jwe:
                using (var rsa = await encryption.GetRsaAsync(ct))
                using (var publicKey = RSA.Create())
                {
                    publicKey.ImportParameters(rsa.ExportParameters(false));
                    return (TokenEncryptionService.EncryptJwe(token, publicKey), "JWE");
                }
            case AccessTokenFormat.Pqc:
                using (var kem = await encryption.GetKemAsync(ct))
                using (var publicKey = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, kem.ExportEncapsulationKey()))
                    return (TokenEncryptionService.EncryptPqc(token, publicKey), "PQC-Envelope");
            default:
                throw new InvalidOperationException("Unsupported access token format in refresh session.");
        }
    }

    private static (string Value, RefreshToken Entity) CreateRefreshToken(Guid sessionId, DateTimeOffset now)
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        string value;
        try { value = Base64UrlEncoder.Encode(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        return (value, new RefreshToken { Hash = HashRefreshToken(value), SessionId = sessionId, CreatedAt = now });
    }

    private static bool IsValidRefreshTokenFormat(string? token) =>
        token is { Length: 43 } && token.All(c =>
            c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_');

    private static string HashRefreshToken(string token) =>
        Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(token)));

    private static IssuedTokenResult ToIssuedResult(AccessTokenResult access, string refreshToken, DateTimeOffset refreshExpiresAt) =>
        new(access.AccessToken, access.TokenType, access.ExpiresIn, access.Alg, access.Kid,
            access.TokenLength, access.SignatureLength, refreshToken, refreshExpiresAt);

    private sealed record AccessTokenResult(string AccessToken, string TokenType, int ExpiresIn, string Alg,
        string Kid, int TokenLength, int SignatureLength);

    public static TokenValidationParameters CreateValidationParameters(PqcJwtOptions o, SigningKeyService keys) => new()
    {
        ValidIssuer = o.Issuer,
        ValidAudience = o.Audience,
        ValidAlgorithms = [Crypto.MlDsaAlgorithms.MlDsa44, Crypto.MlDsaAlgorithms.MlDsa65, Crypto.MlDsaAlgorithms.MlDsa87],
        ValidateIssuerSigningKey = true,
        RequireSignedTokens = true,
        ClockSkew = TimeSpan.FromSeconds(30),
        NameClaimType = JwtRegisteredClaimNames.UniqueName,
        RoleClaimType = "role",
        IssuerSigningKeyResolver = (_, _, kid, _) => keys.ResolveValidationKeys(kid)
    };

    public static async Task<TokenValidationResult> ValidateAsync(string token, TokenValidationParameters parameters) =>
        await Handler.ValidateTokenAsync(token, parameters);
}
