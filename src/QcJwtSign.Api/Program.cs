using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Secrets;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using QcJwtSign.Api.Data;
using QcJwtSign.Api.Endpoints;
using QcJwtSign.Api.OpenApi;
using QcJwtSign.Api.Services;
using Scalar.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<PqcJwtOptions>(builder.Configuration.GetSection(PqcJwtOptions.Section));
builder.Services.Configure<KeyVaultOptions>(builder.Configuration.GetSection(KeyVaultOptions.Section));

builder.Services.AddDbContext<AppDbContext>(o =>
    o.UseNpgsql(builder.Configuration.GetConnectionString("Postgres")));

builder.Services.AddHttpClient(nameof(EmulatorManagedIdentityCredential));
builder.Services.AddSingleton(sp =>
{
    var kv = sp.GetRequiredService<IOptions<KeyVaultOptions>>().Value;
    var http = sp.GetRequiredService<IHttpClientFactory>().CreateClient(nameof(EmulatorManagedIdentityCredential));
    var clientOptions = new SecretClientOptions { DisableChallengeResourceVerification = true };
    if (kv.TrustEmulatorCertificate)
    {
        clientOptions.Transport = new HttpClientTransport(new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        });
    }
    return new SecretClient(new Uri(kv.VaultUri), new EmulatorManagedIdentityCredential(http, new Uri(kv.TokenEndpoint)), clientOptions);
});

builder.Services.AddSingleton<KeyVaultCertificateStore>();
builder.Services.AddSingleton<SigningKeyService>();
builder.Services.AddSingleton<TokenEncryptionService>();
builder.Services.AddSingleton<EncryptedTokenValidator>();
builder.Services.AddScoped<TokenService>();
builder.Services.AddSingleton<IPasswordHasher<AppUser>, PasswordHasher<AppUser>>();

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer()
    .AddScheme<AuthenticationSchemeOptions, EncryptedBearerHandler>(EncryptedBearerHandler.SchemeName, _ => { });
builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<IOptions<PqcJwtOptions>, SigningKeyService>((o, pqc, keys) =>
    {
        o.MapInboundClaims = false;
        o.TokenValidationParameters = TokenService.CreateValidationParameters(pqc.Value, keys);
    });
builder.Services.AddAuthorization();

builder.Services.AddOpenApi(o =>
{
    o.AddDocumentTransformer<BearerSecuritySchemeTransformer>();
    o.AddOperationTransformer<BearerSecurityOperationTransformer>();
});

var app = builder.Build();

await InitializeAsync(app);

app.MapOpenApi();
app.MapScalarApiReference(o => o
    .WithTitle("QC JWT Sign POC")
    .AddPreferredSecuritySchemes(BearerSecuritySchemeTransformer.SchemeName));
app.MapGet("/", () => Results.Redirect("/scalar")).ExcludeFromDescription();

app.UseAuthentication();
app.UseAuthorization();

app.MapApiEndpoints();

app.Run();

static async Task InitializeAsync(WebApplication app)
{
    await using var scope = app.Services.CreateAsyncScope();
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
    var seedUsers = app.Configuration.GetSection("SeedUsers").Get<SeedUser[]>() ?? [];
    foreach (var seed in seedUsers)
    {
        if (await db.Users.AnyAsync(u => u.Username == seed.Username))
            continue;
        var user = new AppUser { Username = seed.Username, PasswordHash = "", Roles = seed.Roles };
        user.PasswordHash = hasher.HashPassword(user, seed.Password);
        db.Users.Add(user);
    }
    await db.SaveChangesAsync();

    await app.Services.GetRequiredService<SigningKeyService>().InitializeAsync(CancellationToken.None);
}

internal sealed record SeedUser(string Username, string Password, string Roles);
