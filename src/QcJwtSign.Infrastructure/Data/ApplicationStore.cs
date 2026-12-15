using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using QcJwtSign.Api.Services;

namespace QcJwtSign.Api.Data;

public sealed class ApplicationStore(AppDbContext db) : IApplicationStore
{
    public Task<bool> UserExistsAsync(string username, CancellationToken ct) => db.Users.AnyAsync(u => u.Username == username, ct);
    public Task<AppUser?> FindUserAsync(string username, CancellationToken ct) => db.Users.SingleOrDefaultAsync(u => u.Username == username, ct);
    public Task<AppUser> GetUserAsync(Guid id, CancellationToken ct) => db.Users.SingleAsync(u => u.Id == id, ct);
    public void AddUser(AppUser user) => db.Users.Add(user);
    public void AddSession(RefreshSession session) => db.RefreshSessions.Add(session);
    public void AddRefreshToken(RefreshToken token) => db.RefreshTokens.Add(token);
    public void AddIssuedToken(IssuedToken token) => db.IssuedTokens.Add(token);
    public Task<Guid?> FindSessionIdAsync(string hash, CancellationToken ct) => db.RefreshTokens.AsNoTracking().Where(t => t.Hash == hash).Select(t => (Guid?)t.SessionId).SingleOrDefaultAsync(ct);
    public async Task<RefreshSession?> LockSessionAsync(Guid id, CancellationToken ct) => (await db.RefreshSessions.FromSqlInterpolated($"SELECT * FROM refresh_sessions WHERE \"Id\" = {id} FOR UPDATE").ToListAsync(ct)).SingleOrDefault();
    public Task<RefreshToken> GetRefreshTokenAsync(string hash, Guid sessionId, CancellationToken ct) => db.RefreshTokens.SingleAsync(t => t.Hash == hash && t.SessionId == sessionId, ct);
    public async Task<IReadOnlyList<IssuedToken>> GetIssuedTokensAsync(int take, CancellationToken ct) => await db.IssuedTokens.AsNoTracking().OrderByDescending(t => t.IssuedAt).Take(take).ToListAsync(ct);
    public async Task<IReadOnlyList<SigningKey>> GetSigningKeysAsync(CancellationToken ct) => await db.SigningKeys.AsNoTracking().OrderByDescending(k => k.CreatedAt).ToListAsync(ct);
    public Task<SigningKey?> FindSigningKeyAsync(string kid, CancellationToken ct) => db.SigningKeys.AsNoTracking().SingleOrDefaultAsync(k => k.Kid == kid, ct);
    public async Task SaveChangesAsync(CancellationToken ct) => await db.SaveChangesAsync(ct);
    public async Task<IStoreTransaction> BeginTransactionAsync(CancellationToken ct) => new StoreTransaction(await db.Database.BeginTransactionAsync(ct));

    private sealed class StoreTransaction(IDbContextTransaction transaction) : IStoreTransaction
    {
        public Task CommitAsync(CancellationToken ct) => transaction.CommitAsync(ct);
        public ValueTask DisposeAsync() => transaction.DisposeAsync();
    }
}
