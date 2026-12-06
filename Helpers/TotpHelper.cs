using System.Security.Cryptography;
using System.Text;
using ClassIsland.TotpAuthPlugin.Models;

namespace ClassIsland.TotpAuthPlugin.Helpers;

/// <summary>
/// TOTP（RFC 6238）实现，附带 RFC 4648 Base32 编解码。
/// 只依赖 BCL，没有额外依赖。
public static class TotpHelper
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /// <summary>
    /// 生成一个新的随机 Base32 密钥（默认 20 字节，即 32 个字符，符合 RFC 推荐长度）。
    /// </summary>
    public static string GenerateSecret(int byteLength = 20)
    {
        return Base32Encode(RandomNumberGenerator.GetBytes(byteLength));
    }

    /// <summary>
    /// 规整密钥：去掉空格、连字符、等号与多余大小写差异。
    /// </summary>
    public static string NormalizeSecret(string? secret)
    {
        if (string.IsNullOrWhiteSpace(secret))
        {
            return "";
        }

        var builder = new StringBuilder(secret.Length);
        foreach (var c in secret)
        {
            if (c is ' ' or '-' or '=')
            {
                continue;
            }

            builder.Append(char.ToUpperInvariant(c));
        }

        return builder.ToString();
    }

    /// <summary>
    /// 校验密钥是否合法。
    /// </summary>
    public static bool TryNormalizeSecret(string? secret, out string normalized, out string error)
    {
        normalized = NormalizeSecret(secret);
        error = "";
        if (string.IsNullOrEmpty(normalized))
        {
            error = "密钥不能为空。";
            return false;
        }

        try
        {
            var key = Base32Decode(normalized);
            if (key.Length < 10)
            {
                error = "密钥太短，至少需要 10 字节（16 个 Base32 字符）。";
                return false;
            }
        }
        catch (FormatException e)
        {
            error = e.Message;
            return false;
        }

        return true;
    }

    public static string Base32Encode(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0)
        {
            return "";
        }

        var output = new StringBuilder((data.Length + 4) / 5 * 8);
        var buffer = 0;
        var bitsLeft = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                bitsLeft -= 5;
                output.Append(Base32Alphabet[(buffer >> bitsLeft) & 0x1F]);
                buffer &= (1 << bitsLeft) - 1;
            }
        }

        if (bitsLeft > 0)
        {
            output.Append(Base32Alphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
        }

        return output.ToString();
    }

    /// <exception cref="FormatException">密钥包含非法字符时抛出。</exception>
    public static byte[] Base32Decode(string secret)
    {
        var cleaned = NormalizeSecret(secret);
        var output = new List<byte>(cleaned.Length * 5 / 8 + 1);
        var buffer = 0;
        var bitsLeft = 0;
        foreach (var c in cleaned)
        {
            var index = Base32Alphabet.IndexOf(c);
            if (index < 0)
            {
                throw new FormatException($"密钥包含无效字符“{c}”。");
            }

            buffer = (buffer << 5) | index;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                bitsLeft -= 8;
                output.Add((byte)((buffer >> bitsLeft) & 0xFF));
                buffer &= (1 << bitsLeft) - 1;
            }
        }

        return output.ToArray();
    }

    /// <summary>
    /// 按指定时间点生成 TOTP 验证码。
    /// </summary>
    public static string GenerateCode(string secret, int digits, int period, string algorithm,
        DateTimeOffset? timestamp = null)
    {
        digits = Math.Clamp(digits, 6, 10);
        period = Math.Clamp(period, 10, 120);
        var unix = (timestamp ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        var step = unix / period;

        Span<byte> counter = stackalloc byte[8];
        for (var i = 7; i >= 0; i--)
        {
            counter[i] = (byte)(step & 0xFF);
            step >>= 8;
        }

        var key = Base32Decode(secret);
        using var hmac = CreateHmac(algorithm, key);
        var hash = hmac.ComputeHash(counter.ToArray());
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24)
                     | (hash[offset + 1] << 16)
                     | (hash[offset + 2] << 8)
                     | hash[offset + 3];
        var modulo = (int)Math.Pow(10, digits);
        return (binary % modulo).ToString($"D{digits}");
    }

    /// <summary>
    /// 校验用户输入的验证码。默认允许前后各 1 个时间步长的偏差，以容忍时钟误差。
    /// </summary>
    public static bool Verify(string? code, string secret, int digits, int period, string algorithm,
        int allowedDriftSteps = 1, DateTimeOffset? timestamp = null)
    {
        digits = Math.Clamp(digits, 6, 10);
        var input = NormalizeCode(code);
        if (input.Length != digits)
        {
            return false;
        }

        var now = timestamp ?? DateTimeOffset.UtcNow;
        for (var i = -allowedDriftSteps; i <= allowedDriftSteps; i++)
        {
            var expected = GenerateCode(secret, digits, period, algorithm, now.AddSeconds(i * period));
            if (CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(input), Encoding.ASCII.GetBytes(expected)))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// 只保留数字字符，用于清洗用户输入。
    /// </summary>
    public static string NormalizeCode(string? code)
    {
        if (string.IsNullOrEmpty(code))
        {
            return "";
        }

        var builder = new StringBuilder(code.Length);
        foreach (var c in code)
        {
            if (char.IsDigit(c))
            {
                builder.Append(c);
            }
        }

        return builder.ToString();
    }

    /// <summary>
    /// 生成用于导入验证器应用的 otpauth:// 链接。
    public static string BuildOtpauthUri(TotpAuthorizeSettings settings)
    {
        var issuer = string.IsNullOrWhiteSpace(settings.Issuer) ? "ClassIsland" : settings.Issuer.Trim();
        var account = string.IsNullOrWhiteSpace(settings.AccountName) ? "ClassIsland" : settings.AccountName.Trim();
        var label = $"{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(account)}";
        var algorithm = NormalizeAlgorithm(settings.Algorithm).ToUpperInvariant();
        return $"otpauth://totp/{label}?secret={settings.Secret}" +
               $"&issuer={Uri.EscapeDataString(issuer)}" +
               $"&algorithm={algorithm}&digits={settings.Digits}&period={settings.Period}";
    }

    public static string NormalizeAlgorithm(string? algorithm)
    {
        return algorithm?.Trim().ToUpperInvariant() switch
        {
            "SHA256" => "SHA256",
            "SHA512" => "SHA512",
            _ => "SHA1"
        };
    }

    private static HMAC CreateHmac(string algorithm, byte[] key)
    {
        return NormalizeAlgorithm(algorithm) switch
        {
            "SHA256" => new HMACSHA256(key),
            "SHA512" => new HMACSHA512(key),
            _ => new HMACSHA1(key)
        };
    }
}
