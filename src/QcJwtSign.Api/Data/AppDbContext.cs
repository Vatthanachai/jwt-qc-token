using Microsoft.EntityFrameworkCore;

namespace QcJwtSign.Api.Data;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<AppUser> Users => Set<AppUser>();
    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();
    public DbSet<IssuedToken> IssuedTokens => Set<IssuedToken>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<AppUser>(e =>
        {
            e.ToTable("users");
            e.HasIndex(x => x.Username).IsUnique();
            e.Property(x => x.Username).HasMaxLength(100);
        });

        b.Entity<SigningKey>(e =>
        {
            e.ToTable("signing_keys");
            e.HasIndex(x => x.Kid).IsUnique();
            e.Property(x => x.Kid).HasMaxLength(64);
            e.Property(x => x.Algorithm).HasMaxLength(20);
        });

        b.Entity<IssuedToken>(e =>
        {
            e.ToTable("issued_tokens");
            e.HasIndex(x => x.Jti).IsUnique();
            e.Property(x => x.Kid).HasMaxLength(64);
        });
    }
}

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
