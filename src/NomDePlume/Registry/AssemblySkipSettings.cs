using System.Collections.Immutable;
using System.Runtime.Versioning;

using NomDePlume.Verification;

namespace NomDePlume.Registry;

[SupportedOSPlatform("windows")]
public sealed record AssemblySkipSettings
{
    public required AssemblySkipVerificationIdentifier AssemblyIdentifier { get; init; }
    public ImmutableArray<string> Users { get; init; } = [];
    public ImmutableArray<byte> TestPublicKey { get; init; } = [];
    public RegistryView RegistryView { get; init; } = RegistryView.Default;
    
    public bool AppliesToAllUsers => Users.IsDefaultOrEmpty;
    public bool HasTestPublicKey => !TestPublicKey.IsDefaultOrEmpty;
}
