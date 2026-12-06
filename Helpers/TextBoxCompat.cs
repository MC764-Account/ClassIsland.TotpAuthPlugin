using Avalonia.Controls;

namespace ClassIsland.TotpAuthPlugin.Helpers;

/// <summary>
/// 兼容 ClassIsland 2.1（Avalonia 11，Watermark）与 2.2（Avalonia 12，PlaceholderText）的占位文本设置。
/// </summary>
public static class TextBoxCompat
{
    public static void SetPlaceholder(TextBox textBox, string text)
    {
#if CI_AVALONIA12
        textBox.PlaceholderText = text;
#else
        textBox.Watermark = text;
#endif
    }
}
