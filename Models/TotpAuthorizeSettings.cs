namespace ClassIsland.TotpAuthPlugin.Models;

/// <summary>
/// 2FA（TOTP）认证方式的设置。此对象会被序列化进凭据字符串中。
/// </summary>
public class TotpAuthorizeSettings
{
    /// <summary>
    /// Base32 编码的密钥。
    /// </summary>
    public string Secret { get; set; } = "";

    /// <summary>
    /// 验证码位数，默认 6 位。
    /// </summary>
    public int Digits { get; set; } = 6;

    /// <summary>
    /// 验证码刷新周期（秒），默认 30 秒。
    /// </summary>
    public int Period { get; set; } = 30;

    /// <summary>
    /// 哈希算法：SHA1 / SHA256 / SHA512，默认 SHA1。
    /// </summary>
    public string Algorithm { get; set; } = "SHA1";

    /// <summary>
    /// 在验证器应用中显示的账户名称。
    /// </summary>
    public string AccountName { get; set; } = "ClassIsland";

    /// <summary>
    /// 在验证器应用中显示的发行方名称。
    /// </summary>
    public string Issuer { get; set; } = "ClassIsland";
}
