using QcJwtSign.Api.Data;

namespace QcJwtSign.Api.Services;

public interface IApplicationStore
{
    Task<bool> UserExistsAsync(string username, CancellationToken ct);
    Task<AppUser?> FindUserAsync(string username, CancellationToken ct);
    Task<AppUser> GetUserAsync(Guid id, CancellationToken ct);
    void AddUser(AppUser user);
    void AddSession(RefreshSession session);
    void AddRefreshToken(RefreshToken token);
    void AddIssuedToken(IssuedToken token);
    Task<Guid?> FindSessionIdAsync(string hash, CancellationToken ct);
    Task<RefreshSession?> LockSessionAsync(Guid id, CancellationToken ct);
    Task<RefreshToken> GetRefreshTokenAsync(string hash, Guid sessionId, CancellationToken ct);
    Task<IReadOnlyList<IssuedToken>> GetIssuedTokensAsync(int take, CancellationToken ct);
    Task<IReadOnlyList<SigningKey>> GetSigningKeysAsync(CancellationToken ct);
    Task<SigningKey?> FindSigningKeyAsync(string kid, CancellationToken ct);
    Task SaveChangesAsync(CancellationToken ct);
    Task<IStoreTransaction> BeginTransactionAsync(CancellationToken ct);
}

public interface IStoreTransaction : IAsyncDisposable
{
    Task CommitAsync(CancellationToken ct);
}
