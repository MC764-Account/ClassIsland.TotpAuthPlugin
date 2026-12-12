using System.Text;
using System.Text.Json.Nodes;

namespace ClassIsland.TotpAuthPlugin.Helpers;

public readonly record struct SecretAudit(int ItemCount, int KeyCount, int ProtectedCount, int PlainCount)
{
    public static SecretAudit Empty => new(0, 0, 0, 0);

    public SecretAudit Add(SecretAudit other) =>
        new(ItemCount + other.ItemCount, KeyCount + other.KeyCount,
            ProtectedCount + other.ProtectedCount, PlainCount + other.PlainCount);

    public bool HasKey => KeyCount > 0;

    public bool Complete => ItemCount == KeyCount;

    public bool AllProtected => KeyCount > 0 && ProtectedCount == KeyCount;

    public bool AllPlain => KeyCount > 0 && PlainCount == KeyCount;
}

public static class CredentialSecretTool
{
    public const string TotpProviderId = "classisland.authProviders.totp";

    private const string ItemsKey = "Items";
    private const string ProviderIdKey = "ProviderId";
    private const string ProviderSettingsKey = "ProviderSettings";
    private const string SecretKey = "Secret";

    public static SecretAudit Audit(string? credentialString)
    {
        var root = TryParse(credentialString);
        if (root is null)
        {
            return SecretAudit.Empty;
        }

        var itemCount = 0;
        var count = 0;
        var protectedCount = 0;
        var plainCount = 0;
        foreach (var (settings, key) in EnumerateSecrets(root, () => itemCount++))
        {
            var value = settings[key]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(value))
            {
                continue;
            }

            count++;
            if (SecretCipher.IsProtected(value))
            {
                protectedCount++;
            }
            else
            {
                plainCount++;
            }
        }

        return new SecretAudit(itemCount, count, protectedCount, plainCount);
    }

    public static bool TryTransform(string? credentialString, bool protect,
        out string result, out string error)
    {
        result = credentialString ?? "";
        error = "";

        if (string.IsNullOrWhiteSpace(credentialString))
        {
            return true;
        }

        var root = TryParse(credentialString);
        if (root is null)
        {
            error = "凭据内容无法解析，已跳过。";
            return false;
        }

        var changed = false;
        foreach (var (settings, key) in EnumerateSecrets(root, null))
        {
            var value = settings[key]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(value))
            {
                continue;
            }

            if (protect)
            {
                if (SecretCipher.IsProtected(value))
                {
                    continue;
                }

                settings[key] = SecretCipher.Protect(value.Trim());
                changed = true;
                continue;
            }

            if (!SecretCipher.IsProtected(value))
            {
                continue;
            }

            if (!SecretCipher.TryUnprotect(value, out var plain) || plain.Length == 0)
            {
                error = "密钥无法解密，主密钥可能已丢失或更换。";
                return false;
            }

            settings[key] = plain;
            changed = true;
        }

        if (!changed)
        {
            return true;
        }

        result = Convert.ToBase64String(Encoding.UTF8.GetBytes(root.ToJsonString()));
        return true;
    }

    private static JsonNode? TryParse(string? credentialString)
    {
        if (string.IsNullOrWhiteSpace(credentialString))
        {
            return null;
        }

        try
        {
            var json = Encoding.UTF8.GetString(Convert.FromBase64String(credentialString));
            return JsonNode.Parse(json);
        }
        catch
        {
            return null;
        }
    }

    private static IEnumerable<(JsonObject Settings, string Key)> EnumerateSecrets(JsonNode root, Action? onItem)
    {
        if (root is not JsonObject rootObject ||
            Get(rootObject, ItemsKey) is not JsonArray items)
        {
            yield break;
        }

        foreach (var node in items)
        {
            if (node is not JsonObject item)
            {
                continue;
            }

            var providerId = TryGetString(item, ProviderIdKey);
            if (!string.Equals(providerId, TotpProviderId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            onItem?.Invoke();

            if (Get(item, ProviderSettingsKey) is not JsonObject settings ||
                !TryGetKey(settings, SecretKey, out var secretKey))
            {
                continue;
            }

            yield return (settings, secretKey);
        }
    }

    private static string? TryGetString(JsonObject obj, string name)
    {
        var node = Get(obj, name);
        if (node is not JsonValue value)
        {
            return null;
        }

        return value.TryGetValue<string>(out var text) ? text : null;
    }

    private static JsonNode? Get(JsonObject obj, string name) =>
        TryGetKey(obj, name, out var key) ? obj[key] : null;

    private static bool TryGetKey(JsonObject obj, string name, out string key)
    {
        foreach (var pair in obj)
        {
            if (string.Equals(pair.Key, name, StringComparison.OrdinalIgnoreCase))
            {
                key = pair.Key;
                return true;
            }
        }

        key = name;
        return false;
    }
}
