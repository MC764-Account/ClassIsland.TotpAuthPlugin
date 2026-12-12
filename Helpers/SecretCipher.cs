using System.Security.Cryptography;
using System.Text;
using ClassIsland.Core;

namespace ClassIsland.TotpAuthPlugin.Helpers;

public static class SecretCipher
{
    private const string Prefix = "enc:v1:";
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private static readonly Lazy<byte[]> MasterKey =
        new(LoadOrCreateKey, LazyThreadSafetyMode.ExecutionAndPublication);

    public static bool IsProtected(string? value) =>
        !string.IsNullOrEmpty(value) && value.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase);

    public static string Protect(string plain)
    {
        if (string.IsNullOrEmpty(plain))
        {
            return string.Empty;
        }

        var plainBytes = Encoding.UTF8.GetBytes(plain);
        var nonce = new byte[NonceSize];
        RandomNumberGenerator.Fill(nonce);

        var payload = new byte[NonceSize + plainBytes.Length + TagSize];
        var cipherBytes = payload.AsSpan(NonceSize, plainBytes.Length);
        var tag = payload.AsSpan(NonceSize + plainBytes.Length, TagSize);

        using (var aes = new AesGcm(MasterKey.Value, TagSize))
        {
            aes.Encrypt(nonce, plainBytes, cipherBytes, tag);
        }

        nonce.CopyTo(payload, 0);
        return Prefix + Convert.ToBase64String(payload);
    }

    public static bool TryUnprotect(string? value, out string plain)
    {
        plain = string.Empty;
        if (!IsProtected(value))
        {
            return false;
        }

        try
        {
            var payload = Convert.FromBase64String(value![Prefix.Length..]);
            if (payload.Length < NonceSize + TagSize)
            {
                return false;
            }

            var nonce = payload.AsSpan(0, NonceSize);
            var cipher = payload.AsSpan(NonceSize, payload.Length - NonceSize - TagSize);
            var tag = payload.AsSpan(payload.Length - TagSize, TagSize);

            var plainBytes = new byte[cipher.Length];
            using (var aes = new AesGcm(MasterKey.Value, TagSize))
            {
                aes.Decrypt(nonce, cipher, tag, plainBytes);
            }

            plain = Encoding.UTF8.GetString(plainBytes);
            return true;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    public static string UnprotectOrPlain(string? value) =>
        TryUnprotect(value, out var plain) ? plain : value ?? string.Empty;

    public static void EnsureMasterKey() => _ = MasterKey.Value;

    private static string KeyFilePath =>
        Path.Combine(CommonDirectories.AppConfigPath, "totp-auth.master");

    public static void EnsureMigrated()
    {
        try
        {
            var directory = CommonDirectories.AppConfigPath;
            var legacyPath = Path.Combine(directory, "totp-auth.key");
            var targetPath = KeyFilePath;
            if (File.Exists(targetPath) || !File.Exists(legacyPath))
            {
                return;
            }

            var bytes = File.ReadAllBytes(legacyPath);
            if (bytes.Length != 32)
            {
                return;
            }

            var looksLikeText = bytes.All(b => b is 9 or 10 or 13 || b is >= 32 and < 127) &&
                                (bytes.Contains((byte)'=') || bytes.Contains((byte)':'));
            if (looksLikeText)
            {
                return;
            }

            File.Move(legacyPath, targetPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {

        }
    }

    private static byte[] LoadOrCreateKey()
    {
        EnsureMigrated();
        try
        {
            var path = KeyFilePath;
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);

            if (File.Exists(path))
            {
                var existing = File.ReadAllBytes(path);
                if (existing.Length == 32)
                {
                    return existing;
                }

                var trimmed = existing
                    .SkipWhile(b => b is 0xEF or 0xBB or 0xBF)
                    .ToArray();
                var length = trimmed.Length;
                while (length > 0 && trimmed[length - 1] is 10 or 13 or 32)
                {
                    length--;
                }

                if (length == 32)
                {
                    var repaired = trimmed[..32];
                    File.WriteAllBytes(path, repaired);
                    return repaired;
                }
            }

            var key = RandomNumberGenerator.GetBytes(32);
            File.WriteAllBytes(path, key);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            return key;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {

            var seed = $"{Environment.MachineName}|{Environment.UserName}|ClassIsland.TotpAuthPlugin.v1";
            return Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(seed), Encoding.UTF8.GetBytes("classisland-totp-salt"),
                210_000, HashAlgorithmName.SHA256, 32);
        }
    }
}
