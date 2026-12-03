using System.Runtime.Versioning;

namespace NomDePlume.Registry;

[Flags]
[SupportedOSPlatform("windows")]
public enum RegistryView
{
    Default = 0,
    Registry32 = 1,
    Registry64 = 2,
}
