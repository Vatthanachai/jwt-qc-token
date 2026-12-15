using Microsoft.EntityFrameworkCore;

namespace QcJwtSign.Api.Data;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<AppUser> Users => Set<AppUser>();
    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();
    public DbSet<IssuedToken> IssuedTokens => Set<IssuedToken>();
    public DbSet<RefreshSession> RefreshSessions => Set<RefreshSession>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();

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

        b.Entity<RefreshSession>(e =>
        {
            e.ToTable("refresh_sessions");
            e.Property(x => x.Format).HasConversion<string>().HasMaxLength(16);
            e.HasOne<AppUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<RefreshToken>(e =>
        {
            e.ToTable("refresh_tokens");
            e.HasKey(x => x.Hash);
            e.Property(x => x.Hash).HasMaxLength(64);
            e.HasOne<RefreshSession>().WithMany().HasForeignKey(x => x.SessionId).OnDelete(DeleteBehavior.Cascade);
        });
    }
}

