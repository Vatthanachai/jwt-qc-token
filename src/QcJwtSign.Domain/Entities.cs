namespace QcJwtSign.Api.Data;

public sealed class AppUser
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public required string Username { get; set; }
    public required string PasswordHash { get; set; }
    public string Roles { get; set; } = "user";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Public metadata of a PQC signing certificate. The private key lives only in Key Vault.</summary>
public sealed class SigningKey
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public required string Kid { get; set; }
    public required string Algorithm { get; set; }
    public required string Subject { get; set; }
    public required string Issuer { get; set; }
    public required string SerialNumber { get; set; }
    public DateTimeOffset NotBefore { get; set; }
    public DateTimeOffset NotAfter { get; set; }
    public required string CertificatePem { get; set; }
    public required string VaultSecretName { get; set; }
    public string? VaultSecretVersion { get; set; }
    public bool IsActive { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? RetiredAt { get; set; }
}

public sealed class IssuedToken
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public required string Jti { get; set; }
    public required string Username { get; set; }
    public required string Kid { get; set; }
    public required string Algorithm { get; set; }
    public int TokenLength { get; set; }
    public DateTimeOffset IssuedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
}

public enum AccessTokenFormat
{
    Signed,
    Jwe,
    Pqc
}

public sealed class RefreshSession
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public Guid UserId { get; set; }
    public AccessTokenFormat Format { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
}

public sealed class RefreshToken
{
    public required string Hash { get; set; }
    public Guid SessionId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? UsedAt { get; set; }
}
