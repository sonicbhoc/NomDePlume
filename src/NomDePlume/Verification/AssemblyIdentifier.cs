using System.Runtime.CompilerServices;
using System.Runtime.Versioning;

namespace NomDePlume.Verification;

[Union]
public readonly record struct AssemblyIdentifier
{
    private enum AssemblyIdentifierType
    {
        FilePath,
        SkipIdentifier
    }

    private readonly AssemblyIdentifierType _type;
    private readonly FilePath _assemblyPath;
    private readonly AssemblySkipVerificationIdentifier _skipId;

    public object Value => _type switch
    {
        AssemblyIdentifierType.FilePath => _assemblyPath,
        AssemblyIdentifierType.SkipIdentifier => _skipId,
        _ => throw new ArgumentOutOfRangeException(nameof(_type), _type, "Unknown assembly identifier")
    };

    public AssemblyIdentifier(FilePath assemblyPath)
    {
        _type = AssemblyIdentifierType.FilePath;
        _assemblyPath = assemblyPath;
    }

    [SupportedOSPlatform("windows")]
    public AssemblyIdentifier(AssemblySkipVerificationIdentifier skipId)
    {
        _type = AssemblyIdentifierType.SkipIdentifier;
        _skipId = skipId;
    }
}
