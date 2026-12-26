using System.Security.Claims;
using System.Text.Json;

namespace Harpo.Security;

/// <summary>
/// What a provider says about somebody, under the names it uses. From their token and from
/// the provider's user info address: some, such as Authelia, put almost nothing in the token.
/// </summary>
public sealed class ProviderClaims
{
    private readonly Dictionary<string, List<string>> _values = new(StringComparer.Ordinal);

    public ProviderClaims Add(IEnumerable<Claim> claims)
    {
        foreach (var claim in claims)
        {
            Add(claim.Type, claim.Value);
        }
        return this;
    }

    public ProviderClaims Add(ProviderClaims more)
    {
        foreach (var (name, values) in more._values)
        {
            values.ForEach(value => Add(name, value));
        }
        return this;
    }

    public ProviderClaims Add(JsonElement answer)
    {
        if (answer.ValueKind != JsonValueKind.Object)
        {
            return this;
        }
        foreach (var property in answer.EnumerateObject())
        {
            foreach (var value in property.Value.ValueKind == JsonValueKind.Array ? property.Value.EnumerateArray().ToArray() : [property.Value])
            {
                if (value.ValueKind != JsonValueKind.Null)
                {
                    Add(property.Name, value.ValueKind == JsonValueKind.String ? value.GetString()! : value.GetRawText());
                }
            }
        }
        return this;
    }

    private void Add(string name, string value)
    {
        if (!_values.TryGetValue(name, out var values))
        {
            _values[name] = values = [];
        }
        values.Add(value);
    }

    /// <summary>The first value, which is the token's if both have one.</summary>
    public string? First(string name) => _values.TryGetValue(name, out var values) ? values[0] : null;

    public bool Has(string name) => _values.ContainsKey(name);

    /// <summary>Whether one of the values is exactly this one.</summary>
    public bool Has(string name, string value) => _values.TryGetValue(name, out var values) && values.Contains(value, StringComparer.Ordinal);
}
