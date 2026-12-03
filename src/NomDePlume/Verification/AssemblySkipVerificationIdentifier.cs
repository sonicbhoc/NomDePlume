using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;

namespace NomDePlume.Verification;

[SupportedOSPlatform("windows")]
public readonly record struct AssemblySkipVerificationIdentifier : ISpanParsable<AssemblySkipVerificationIdentifier>, ISpanFormattable
{
    private const int TokenByteLength = 8;

    private static readonly SearchValues<char> InvalidNameChars =
        SearchValues.Create('/', '\\', ':', '=', ',', '"', '\0', '\r', '\n', '\t');

    private static readonly SearchValues<char> ValidPublicKeyTokenChars =
        SearchValues.Create("0123456789abcdefABCDEF");

    public string? AssemblySimpleName { get; }
    public ulong? PublicKeyToken { get; }

    public bool MatchesAnyAssembly => AssemblySimpleName is null;
    public bool MatchesAnyPublicKey => PublicKeyToken is null;

    private AssemblySkipVerificationIdentifier(string? assemblySimpleName, ulong? publicKeyToken)
    {
        AssemblySimpleName = assemblySimpleName switch
        {
            "*" => null,
            _ => assemblySimpleName
        };

        PublicKeyToken = publicKeyToken;
    }

    private static bool IsValidAssemblyName(ReadOnlySpan<char> name) =>
        name is "*"
        || (!name.IsEmpty
             && !char.IsWhiteSpace(name[0])
             && !char.IsWhiteSpace(name[^1])
             && !name.ContainsAny(InvalidNameChars));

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
                : ulong.Parse(publicKeyToken, NumberStyles.HexNumber, NumberFormatInfo.InvariantInfo));
    }

    public override string ToString() => ToString(null, CultureInfo.InvariantCulture);

    public string ToString(string? format, IFormatProvider? formatProvider) =>
        string.Create(
            AssemblySimpleName?.Length ?? 1
                + 1 // comma
                + (PublicKeyToken.HasValue ? 16 : 1)
            , this, static (span, format) =>
        {
            format.TryFormat(span, out _, default, CultureInfo.InvariantCulture);
        });

    public bool TryFormat(Span<char> destination, out int charsWritten, ReadOnlySpan<char> format, IFormatProvider? provider)
    {
        string result = this switch
        {
            { MatchesAnyAssembly: true, MatchesAnyPublicKey: true } => "*,*",
            { MatchesAnyAssembly: true, MatchesAnyPublicKey: false } => $"*,{PublicKeyToken:x16}",
            { MatchesAnyAssembly: false, MatchesAnyPublicKey: true } => $"{AssemblySimpleName},*",
            { MatchesAnyAssembly: false, MatchesAnyPublicKey: false } => $"{AssemblySimpleName},{PublicKeyToken:x16}"
        };

        return destination.TryWrite(
            CultureInfo.InvariantCulture,
            $"{result}",
            out charsWritten);
    }

    public static AssemblySkipVerificationIdentifier Parse(string s, IFormatProvider? provider)
    {
        return TryParse(s, provider, out AssemblySkipVerificationIdentifier result)
            ? result
            : throw new FormatException("Failed to parse assembly identifier.");
    }

    public static bool TryParse([NotNullWhen(true)] string? s, IFormatProvider? provider, out AssemblySkipVerificationIdentifier result)
    {
        if (string.IsNullOrWhiteSpace(s))
        {
            result = default;
            return false;
        }

        return TryParse(s.AsSpan(), provider, out result);
    }

    public static AssemblySkipVerificationIdentifier Parse(ReadOnlySpan<char> s, IFormatProvider? provider)
    {
        return TryParse(s, provider, out AssemblySkipVerificationIdentifier result)
            ? result
            : throw new FormatException("Failed to parse assembly identifier.");
    }

    public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out AssemblySkipVerificationIdentifier result)
    {
        if (s.IsEmpty)
        {
            result = default;
            return false;
        }

        var commaIndex = s.LastIndexOf(',');

        if (commaIndex <= 0)
        {
            result = default;
            return false;
        }

        var assemblySimpleName = s[..commaIndex].Trim();
        var pubKeyToken = s[(commaIndex + 1)..].Trim();

        if (!IsValidAssemblyName(s) || !IsValidPubKeyToken(s))
        {
            result = default;
            return false;
        }

        result = new AssemblySkipVerificationIdentifier(
            assemblySimpleName.ToString(),
            pubKeyToken is "*"
                ? null
                : ulong.Parse(pubKeyToken, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
        return true;
    }

    private static bool IsValidPubKeyToken(ReadOnlySpan<char> token)
    {
        if (token is "*")
        {
            return true;
        }

        return token.Length is 16 && !token.ContainsAnyExcept(ValidPublicKeyTokenChars);
    }
}
