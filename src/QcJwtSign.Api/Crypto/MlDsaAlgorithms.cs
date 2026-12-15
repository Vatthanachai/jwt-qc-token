using System.Security.Cryptography;

namespace QcJwtSign.Api.Crypto;

/// <summary>
/// JOSE algorithm identifiers for ML-DSA (FIPS 204) as defined by draft-ietf-cose-dilithium.
/// </summary>
public static class MlDsaAlgorithms
{
    public const string MlDsa44 = "ML-DSA-44";
    public const string MlDsa65 = "ML-DSA-65";
    public const string MlDsa87 = "ML-DSA-87";

    public static MLDsaAlgorithm ToMLDsaAlgorithm(string jwsAlg) => jwsAlg switch
    {
        MlDsa44 => MLDsaAlgorithm.MLDsa44,
        MlDsa65 => MLDsaAlgorithm.MLDsa65,
        MlDsa87 => MLDsaAlgorithm.MLDsa87,
        _ => throw new NotSupportedException($"Unsupported ML-DSA algorithm '{jwsAlg}'.")
    };
}
