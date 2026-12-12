using Avalonia.Controls;

namespace ClassIsland.TotpAuthPlugin.Helpers;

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
