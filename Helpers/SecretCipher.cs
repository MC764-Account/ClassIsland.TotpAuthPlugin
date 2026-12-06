using System.Security.Cryptography;
using System.Text;
using ClassIsland.Core;

namespace ClassIsland.TotpAuthPlugin.Helpers;

/// <summary>
/// 用 AES-256-GCM 保护 2FA 密钥。设置里只保存密文，明文仅在内存中出现。
/// </summary>
public static class SecretCipher
{
    private const string Prefix = "enc:v1:";
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private static readonly Lazy<byte[]> MasterKey =
        new(LoadOrCreateKey, LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>
    /// 判断字符串是否是本插件生成的密文。
    /// </summary>
    public static bool IsProtected(string? value) =>
        !string.IsNullOrEmpty(value) && value.StartsWith(Prefix, StringComparison.Ordinal);

    /// <summary>
    /// 把明文密钥加密成 <c>enc:v1:base64(nonce|cipher|tag)</c>。
    /// </summary>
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

    /// <summary>
    /// 尝试解密密文；不是密文或密钥不匹配时返回 <c>false</c>。
    /// </summary>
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

    /// <summary>
    /// 密文则解密，兼容旧版本遗留的明文。
    /// </summary>
    public static string UnprotectOrPlain(string? value) =>
        TryUnprotect(value, out var plain) ? plain : value ?? string.Empty;

    /// <summary>
    /// 唯一的密钥位置：ClassIsland 配置目录下的 totp-auth.key。
    /// 不再兼容任何旧位置。
    /// </summary>
    private static string KeyFilePath =>
        Path.Combine(CommonDirectories.AppConfigPath, "totp-auth.key");

    private static byte[] LoadOrCreateKey()
    {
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
            // 配置目录不可写时的最后兜底：按机器/用户派生，不落盘。
            // 注意这只保证重启后能解密，不提供跨机器恢复能力。
            var seed = $"{Environment.MachineName}|{Environment.UserName}|ClassIsland.TotpAuthPlugin.v1";
            return Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(seed), Encoding.UTF8.GetBytes("classisland-totp-salt"),
                210_000, HashAlgorithmName.SHA256, 32);
        }
    }
}
