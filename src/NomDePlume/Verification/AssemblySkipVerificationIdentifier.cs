using System.Buffers;
using System.Globalization;
using System.Runtime.CompilerServices;

namespace NomDePlume.Verification;

public readonly record struct AssemblySkipVerificationIdentifier : ISpanParsable<AssemblySkipVerificationIdentifier>, ISpanFormattable
{
    private const int TokenByteLength = 8;
    private const int TokenHexLength = TokenByteLength * 2;

    private static readonly SearchValues<char> InvalidNameChars =
        SearchValues.Create(['/', '\\', ':', '=', ',', '"', '\0', '\r', '\n', '\t']);

    public string? AssemblySimpleName { get; }
    public ulong? PublicKeyToken { get; }
    
    public bool MatchesAnyAssembly => AssemblySimpleName is null;
    public bool MatchesAnyPublicKey => PublicKeyToken is null;

    private AssemblySkipVerificationIdentifier(string? assemblySimpleName, ulong? publicKeyToken)
    {
        AssemblySimpleName = assemblySimpleName;
        PublicKeyToken = publicKeyToken;
    }

    private static bool IsValidAssemblyName(ReadOnlySpan<char> name) =>
        !name.IsEmpty
        && !char.IsWhiteSpace(name[0])
        && !char.IsWhiteSpace(name[^1])
        && !name.ContainsAny(InvalidNameChars);
    
    public static AssemblySkipVerificationIdentifier Create(string? assemblySimpleName, ReadOnlySpan<byte> publicKeyToken)
    {
        if (assemblySimpleName is not null && IsValidAssemblyName(assemblySimpleName))
        {
            throw new ArgumentException($"Invalid assembly name: {assemblySimpleName}", nameof(assemblySimpleName));
        }

        if (!publicKeyToken.IsEmpty && publicKeyToken.Length is not TokenByteLength)
        {
            throw new ArgumentException($"Public key token must be exactly {TokenByteLength} bytes", nameof(publicKeyToken));
        }
        
        return new AssemblySkipVerificationIdentifier(
            assemblySimpleName,
            publicKeyToken.IsEmpty
                ? null
                : ulong.Parse(publicKeyToken, NumberStyles.AllowHexSpecifier, NumberFormatInfo.InvariantInfo));
    }
}
