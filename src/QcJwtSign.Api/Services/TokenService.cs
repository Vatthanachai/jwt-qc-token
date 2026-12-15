using System.Security.Claims;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using QcJwtSign.Api.Data;

namespace QcJwtSign.Api.Services;

public sealed record IssuedTokenResult(string AccessToken, string TokenType, int ExpiresIn, string Alg, string Kid, int TokenLength, int SignatureLength);

public sealed class TokenService(SigningKeyService keys, AppDbContext db, IOptions<PqcJwtOptions> options)
{
    private static readonly JsonWebTokenHandler Handler = new() { SetDefaultTimesOnTokenCreation = false };

    public async Task<IssuedTokenResult> IssueAsync(
        AppUser user, CancellationToken ct, Func<string, string>? protect = null, string tokenType = "Bearer")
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

        var protectedToken = protect is null ? token : protect(token);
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
        await db.SaveChangesAsync(ct);

        var signatureLength = Base64UrlEncoder.DecodeBytes(token[(token.LastIndexOf('.') + 1)..]).Length;
        return new IssuedTokenResult(protectedToken, tokenType, o.TokenLifetimeMinutes * 60, active.Algorithm, active.Kid, protectedToken.Length, signatureLength);
    }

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
