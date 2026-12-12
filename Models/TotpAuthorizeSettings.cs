namespace ClassIsland.TotpAuthPlugin.Models;

public class TotpAuthorizeSettings
{

    public string Secret { get; set; } = "";

    public int SecretIndex { get; set; }

    public int Digits { get; set; } = 6;

    public int Period { get; set; } = 30;

    public string Algorithm { get; set; } = "SHA1";

    public string AccountName { get; set; } = "ClassIsland";

    public string Issuer { get; set; } = "ClassIsland";
}
