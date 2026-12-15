using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.EntityFrameworkCore;
using QcJwtSign.Api.Services;

namespace QcJwtSign.Api.Data;

public static class DatabaseInitializer
{
public static async Task InitializeAsync(IServiceProvider services, IConfiguration configuration)
{
    await using var scope = services.CreateAsyncScope();
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    // POC: create schema directly. Use EF migrations for anything beyond a POC.
    await db.Database.EnsureCreatedAsync();
    // EnsureCreated does not add tables to existing POC databases.
    await db.Database.ExecuteSqlRawAsync("""
        CREATE TABLE IF NOT EXISTS refresh_sessions (
            "Id" uuid PRIMARY KEY,
            "UserId" uuid NOT NULL REFERENCES users ("Id") ON DELETE CASCADE,
            "Format" character varying(16) NOT NULL,
            "CreatedAt" timestamp with time zone NOT NULL,
            "ExpiresAt" timestamp with time zone NOT NULL,
            "RevokedAt" timestamp with time zone NULL
        );
        CREATE INDEX IF NOT EXISTS "IX_refresh_sessions_UserId" ON refresh_sessions ("UserId");
        CREATE TABLE IF NOT EXISTS refresh_tokens (
            "Hash" character varying(64) PRIMARY KEY,
            "SessionId" uuid NOT NULL REFERENCES refresh_sessions ("Id") ON DELETE CASCADE,
            "CreatedAt" timestamp with time zone NOT NULL,
            "UsedAt" timestamp with time zone NULL
        );
        CREATE INDEX IF NOT EXISTS "IX_refresh_tokens_SessionId" ON refresh_tokens ("SessionId");
        """);

    var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher<AppUser>>();
    var seedUsers = configuration.GetSection("SeedUsers").Get<SeedUser[]>() ?? [];
    foreach (var seed in seedUsers)
    {
        if (await db.Users.AnyAsync(u => u.Username == seed.Username))
            continue;
        var user = new AppUser { Username = seed.Username, PasswordHash = "", Roles = seed.Roles };
        user.PasswordHash = hasher.HashPassword(user, seed.Password);
        db.Users.Add(user);
    }
    await db.SaveChangesAsync();

    await services.GetRequiredService<ISigningKeyService>().InitializeAsync(CancellationToken.None);
}

private sealed record SeedUser(string Username, string Password, string Roles);

}
