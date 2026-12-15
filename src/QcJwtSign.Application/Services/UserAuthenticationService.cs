using Microsoft.AspNetCore.Identity;
using QcJwtSign.Api.Data;

namespace QcJwtSign.Api.Services;

public interface IUserAuthenticationService
{
    Task<bool> RegisterAsync(string username, string password, CancellationToken ct);
    Task<AppUser?> AuthenticateAsync(string username, string password, CancellationToken ct);
}

public sealed class UserAuthenticationService(IApplicationStore store, IPasswordHasher<AppUser> hasher) : IUserAuthenticationService
{
    public async Task<bool> RegisterAsync(string username, string password, CancellationToken ct)
    {
        if (await store.UserExistsAsync(username, ct)) return false;
        var user = new AppUser { Username = username, PasswordHash = "" };
        user.PasswordHash = hasher.HashPassword(user, password);
        store.AddUser(user);
        await store.SaveChangesAsync(ct);
        return true;
    }

    public async Task<AppUser?> AuthenticateAsync(string username, string password, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password)) return null;
        var user = await store.FindUserAsync(username, ct);
        return user is not null && hasher.VerifyHashedPassword(user, user.PasswordHash, password) != PasswordVerificationResult.Failed
            ? user : null;
    }
}
