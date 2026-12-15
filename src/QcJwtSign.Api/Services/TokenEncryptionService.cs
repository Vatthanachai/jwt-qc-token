using System.Security.Cryptography;
using System.Text;
using Azure;
using Azure.Security.KeyVault.Secrets;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace QcJwtSign.Api.Services;

/// <summary>Local recipient keys and encryption for the interoperability POC.</summary>
public sealed class TokenEncryptionService(SecretClient vault) : IDisposable
{
    private const string RsaSecret = "qc-jwt-recipient-rsa";
    private const string KemSecret = "qc-jwt-recipient-mlkem768";
    private const string KemVersion = "qc-pqc-v1";
    private static readonly byte[] Context = Encoding.UTF8.GetBytes("qc-jwt-sign/poc/mlkem768-a256gcm/v1");
    private static readonly JsonWebTokenHandler Handler = new();
    private readonly SemaphoreSlim _lock = new(1, 1);
    private byte[]? _rsaPrivateKey;
    private byte[]? _kemPrivateKey;

    public async Task<RSA> GetRsaAsync(CancellationToken ct)
    {
        var key = await GetPrivateKeyAsync(false, ct);
        var rsa = RSA.Create();
        try
        {
            rsa.ImportPkcs8PrivateKey(key, out _);
            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    public async Task<MLKem> GetKemAsync(CancellationToken ct)
    {
        if (!MLKem.IsSupported)
            throw new PlatformNotSupportedException("ML-KEM is not supported on this OS.");
        return MLKem.ImportPkcs8PrivateKey(await GetPrivateKeyAsync(true, ct));
    }

    public static string EncryptJwe(string signedToken, RSA recipient)
    {
        var credentials = new EncryptingCredentials(
            new RsaSecurityKey(recipient), SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512);
        return Handler.EncryptToken(signedToken, credentials);
    }

    public static string DecryptJwe(string token, RSA recipient) =>
        Handler.DecryptToken(Handler.ReadJsonWebToken(token), new TokenValidationParameters
        {
            TokenDecryptionKey = new RsaSecurityKey(recipient),
            ValidAlgorithms = [SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512]
        });

    public static string EncryptPqc(string signedToken, MLKem recipient)
    {
        recipient.Encapsulate(out var encapsulation, out var secret);
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, encapsulation, Context);
        try
        {
            var nonce = RandomNumberGenerator.GetBytes(12);
            var plaintext = Encoding.UTF8.GetBytes(signedToken);
            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[16];
            using var aes = new AesGcm(key, tag.Length);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, Context);
            return string.Join('.', KemVersion, Base64UrlEncoder.Encode(encapsulation),
                Base64UrlEncoder.Encode(nonce), Base64UrlEncoder.Encode(ciphertext), Base64UrlEncoder.Encode(tag));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static string DecryptPqc(string token, MLKem recipient)
    {
        var parts = token.Split('.');
        if (parts.Length != 5 || parts[0] != KemVersion)
            throw new FormatException("Invalid PQC envelope.");
        var encapsulation = Base64UrlEncoder.DecodeBytes(parts[1]);
        var nonce = Base64UrlEncoder.DecodeBytes(parts[2]);
        var ciphertext = Base64UrlEncoder.DecodeBytes(parts[3]);
        var tag = Base64UrlEncoder.DecodeBytes(parts[4]);
        if (encapsulation.Length != MLKemAlgorithm.MLKem768.CiphertextSizeInBytes ||
            nonce.Length != 12 || tag.Length != 16)
            throw new FormatException("Invalid PQC envelope.");

        var secret = recipient.Decapsulate(encapsulation);
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, encapsulation, Context);
        try
        {
            var plaintext = new byte[ciphertext.Length];
            using var aes = new AesGcm(key, tag.Length);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, Context);
            return Encoding.UTF8.GetString(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private async Task<byte[]> GetPrivateKeyAsync(bool kem, CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try
        {
            var cached = kem ? _kemPrivateKey : _rsaPrivateKey;
            if (cached is not null)
                return cached;

            var name = kem ? KemSecret : RsaSecret;
            byte[] key;
            try
            {
                var secret = await vault.GetSecretAsync(name, cancellationToken: ct);
                key = Convert.FromBase64String(secret.Value.Value);
            }
            catch (RequestFailedException ex) when (ex.Status == 404)
            {
                if (kem)
                {
                    using var generated = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
                    key = generated.ExportPkcs8PrivateKey();
                }
                else
                {
                    using var generated = RSA.Create(3072);
                    key = generated.ExportPkcs8PrivateKey();
                }

                var secret = new KeyVaultSecret(name, Convert.ToBase64String(key));
                secret.Properties.ContentType = "application/pkcs8";
                await vault.SetSecretAsync(secret, ct);
            }

            if (kem)
                _kemPrivateKey = key;
            else
                _rsaPrivateKey = key;
            return key;
        }
        finally
        {
            _lock.Release();
        }
    }

    public void Dispose()
    {
        if (_rsaPrivateKey is not null) CryptographicOperations.ZeroMemory(_rsaPrivateKey);
        if (_kemPrivateKey is not null) CryptographicOperations.ZeroMemory(_kemPrivateKey);
        _lock.Dispose();
    }
}
