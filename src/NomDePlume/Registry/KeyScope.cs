using System.Runtime.CompilerServices;
using System.Runtime.Versioning;

namespace NomDePlume.Registry;

[SupportedOSPlatform("windows")]
public readonly record struct CurrentUserScope;

[SupportedOSPlatform("windows")]
public readonly record struct MultipleUserScopes(IEnumerable<string> Users);

[Union]
[SupportedOSPlatform("windows")]
public readonly struct UserScope : IUnion
{
    private enum UserScopeType
    {
        CurrentUser,
        MultipleUser
    }

    private readonly CurrentUserScope _currentUserScope;
    private readonly MultipleUserScopes _multipleUserScopes;
    private readonly UserScopeType _valueScope;

    public object Value => _valueScope switch
    {
        UserScopeType.CurrentUser => _currentUserScope,
        UserScopeType.MultipleUser => _multipleUserScopes,
        _ => throw new InvalidOperationException("Unknown value scope")
    };

    public UserScope(CurrentUserScope userScope)
    {
        _currentUserScope = userScope;
        _valueScope = UserScopeType.CurrentUser;
    }

    public UserScope(MultipleUserScopes multipleUserScopes)
    {
        _multipleUserScopes = multipleUserScopes;
        _valueScope = UserScopeType.MultipleUser;
    }

    // Cannot be instantiated without a value
    public bool HasValue => true;

    public bool TryGetValue(out CurrentUserScope value)
    {
        value = _currentUserScope;
        return _valueScope == UserScopeType.CurrentUser;
    }

    public bool TryGetValue(out MultipleUserScopes value)
    {
        value = _multipleUserScopes;
        return _valueScope == UserScopeType.MultipleUser;
    }
}

[SupportedOSPlatform("windows")]
public readonly record struct MachineScope;

[Union]
[SupportedOSPlatform("windows")]
public readonly struct RegistryScope : IUnion
{
    private enum RegistryScopeType
    {
        Machine,
        User
    }

    private readonly RegistryScopeType _valueScope;
    private readonly UserScope _userScope;
    private readonly MachineScope _machineScope;

    public object Value => _valueScope switch
    {
        RegistryScopeType.Machine => _machineScope,
        RegistryScopeType.User => _userScope,
        _ => throw new ArgumentOutOfRangeException(nameof(_valueScope), _valueScope, "Unknown registry scope")
    };

    public RegistryScope(MachineScope machineScope)
    {
        _valueScope = RegistryScopeType.Machine;
        _machineScope = machineScope;
    }

    public RegistryScope(UserScope userScope)
    {
        _valueScope = RegistryScopeType.User;
        _userScope = userScope;
    }

    public bool HasValue => true;

    public bool TryGetValue(out MachineScope value)
    {
        value = _machineScope;
        return _valueScope == RegistryScopeType.Machine;
    }

    public bool TryGetValue(out UserScope value)
    {
        value = _userScope;
        return _valueScope == RegistryScopeType.User;
    }
}
