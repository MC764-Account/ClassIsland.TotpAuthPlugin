using System.Security.Cryptography;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using ClassIsland.Core.Abstractions.Controls;
using ClassIsland.Core.Attributes;
using ClassIsland.Core.Controls;
using ClassIsland.TotpAuthPlugin.Helpers;
using ClassIsland.TotpAuthPlugin.Models;

namespace ClassIsland.TotpAuthPlugin.AuthorizeProvider;

[AuthorizeProviderInfo("classisland.authProviders.totp", "2FA 验证器", "\ue72e")]
public partial class TotpAuthorizeProvider : AuthorizeProviderControlBase<TotpAuthorizeSettings>
{
    private static readonly IBrush GreenBrush = Brush.Parse("#2E7D32");
    private static readonly IBrush YellowBrush = Brush.Parse("#F2A93B");
    private static readonly IBrush RedBrush = Brush.Parse("#D93025");

    private const string EyeGlyph = "\uE813";
    private const string EyeOffGlyph = "\uE817";
    private const string EditGlyph = "\uE7C9";
    private const string CheckGlyph = "\uE424";

    private bool _secretRevealed;
    private bool _checking;
    private bool _editingSecret;
    private string _secretPlain = "";
    private string _readyCode = "";
    private DispatcherTimer? _countdownTimer;

    public TotpAuthorizeProvider()
    {
        InitializeComponent();
        TextBoxCompat.SetPlaceholder(SecretBox, "2FA 密钥");
        ApplySecretMask();
        TextBoxCompat.SetPlaceholder(CodeBox, "动态验证码...");
        Unloaded += (_, _) => StopCountdown();
    }

    private int Digits => Math.Clamp(Settings.Digits, 6, 10);

    private int Period => Math.Clamp(Settings.Period, 10, 120);

    private string Algorithm => TotpHelper.NormalizeAlgorithm(Settings.Algorithm);

    private void TotpAuthorizeProvider_OnLoaded(object sender, RoutedEventArgs e)
    {
        if (IsEditingMode)
        {
            EnsureSecret(true);
            _secretRevealed = false;
            SecretBox.Text = _secretPlain;
            ApplySecretMask();
            ShowReadyState();
            return;
        }

        EnsureSecret(false);
        CodeBox.MaxLength = Digits;
        TextBoxCompat.SetPlaceholder(CodeBox, "动态验证码...");
        StartCountdown();
        var parentItem = this.FindAncestorOfType<ListBoxItem>();
        if (parentItem?.IsSelected == true)
        {
            CodeBox.Focus();
        }
    }

    private void ShowReadyState()
    {
        _editingSecret = false;
        StatusText.Text = "就绪";
        EditIcon.IconSource = new FluentIconSource(EditGlyph) { FontSize = 20 };
        ToolTip.SetTip(EditButton, "编辑密钥");
        SecretEditPanel.IsVisible = false;
        ReadyPanel.IsVisible = true;
        UpdateReadyCode();
        StartCountdown();
    }

    private void ShowSecretEditor()
    {
        _editingSecret = true;
        StatusText.Text = "编辑密钥";
        EditIcon.IconSource = new FluentIconSource(CheckGlyph) { FontSize = 20 };
        ToolTip.SetTip(EditButton, "完成");
        ReadyPanel.IsVisible = false;
        SecretEditPanel.IsVisible = true;
        _secretRevealed = false;
        SecretBox.Text = _secretPlain;
        ApplySecretMask();
        HideEditError();
        SecretBox.Focus();
        SecretBox.CaretIndex = SecretBox.Text?.Length ?? 0;
    }

    private void EditButton_OnClick(object? sender, RoutedEventArgs e)
    {
        if (_editingSecret)
        {
            if (ValidateAuthorizeSettings())
            {
                ShowReadyState();
            }

            return;
        }

        ShowSecretEditor();
    }

    private void SecretBox_OnKeyDown(object? sender, KeyEventArgs e)
    {
        if (!IsEditingMode || e.Key != Key.Enter)
        {
            return;
        }

        e.Handled = true;
        if (ValidateAuthorizeSettings())
        {
            ShowReadyState();
        }
    }

    private void StartCountdown()
    {
        _countdownTimer ??= new DispatcherTimer(TimeSpan.FromMilliseconds(16), DispatcherPriority.Render,
            (_, _) => UpdateCountdown());
        UpdateCountdown();
        _countdownTimer.Start();
    }

    private void StopCountdown()
    {
        _countdownTimer?.Stop();
    }

    private void UpdateCountdown()
    {
        if (!IsEffectivelyVisible)
        {
            return;
        }

        var periodMs = Period * 1000L;
        var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var remainMs = periodMs - nowMs % periodMs;
        var remaining = (int)Math.Ceiling(remainMs / 1000.0);
        var progress = (double)remainMs / periodMs;
        var brush = remaining <= 5 ? RedBrush : remaining <= 10 ? YellowBrush : GreenBrush;
        var text = remaining.ToString();

        if (VerifyPanel.IsVisible)
        {
            if (CountdownText.Text != text)
            {
                CountdownText.Text = text;
            }

            CountdownRing.Progress = progress;
            CountdownRing.RingBrush = brush;
            CountdownText.Foreground = brush;
        }

        if (EditRoot.IsVisible && ReadyPanel.IsVisible)
        {
            var secondChanged = ReadyCountdownText.Text != text;
            ReadyCountdownText.Text = text;
            ReadyRing.Progress = progress;
            ReadyRing.RingBrush = brush;
            ReadyCountdownText.Foreground = brush;
            if (secondChanged)
            {
                UpdateReadyCode();
            }
        }
    }

    private void UpdateReadyCode()
    {
        var secret = ResolvePlainSecret();
        string code;
        try
        {
            code = secret.Length == 0 ? "" : TotpHelper.GenerateCode(secret, Digits, Period, Algorithm);
        }
        catch (FormatException)
        {
            code = "";
        }

        var display = code.Length == 0 ? "--- ---" : SplitCode(code);
        if (display == _readyCode)
        {
            return;
        }

        _readyCode = display;
        ReadyCodeText.Text = display;
    }

    private static string SplitCode(string code)
    {
        if (code.Length < 2)
        {
            return code;
        }

        var half = (code.Length + 1) / 2;
        return code[..half] + " " + code[half..];
    }

    private void EnsureSecret(bool allowGenerate)
    {
        var stored = Settings.Secret ?? "";
        var plain = PluginConfig.ReadPlain(stored);
        if (plain.Length == 0 && stored.Length > 0 && SecretCipher.IsProtected(stored))
        {
            if (!PluginConfig.TryTakeLegacySecret(Settings.SecretIndex, out var adopted) ||
                (plain = PluginConfig.ReadPlain(adopted)).Length == 0)
            {
                _secretPlain = "";
                ShowEditError("原密钥无法解密，请重新生成密钥。");
                return;
            }
        }
        else if (plain.Length == 0 && stored.Length == 0)
        {
            if (PluginConfig.TryTakeLegacySecret(Settings.SecretIndex, out var adopted))
            {
                plain = PluginConfig.ReadPlain(adopted);
            }
        }

        if (!TotpHelper.TryNormalizeSecret(plain, out var normalized, out _))
        {
            normalized = "";
        }

        if (normalized.Length == 0)
        {
            if (!allowGenerate)
            {
                _secretPlain = "";
                return;
            }

            normalized = TotpHelper.GenerateSecret();
        }

        _secretPlain = normalized;
        if (PluginConfig.ReadPlain(Settings.Secret ?? "") != normalized)
        {
            Settings.Secret = SecretCipher.Protect(normalized);
        }

        HideEditError();
    }

    private string ResolvePlainSecret()
    {
        if (_secretPlain.Length > 0)
        {
            return SecretCipher.IsProtected(_secretPlain) ? PluginConfig.ReadPlain(_secretPlain) : _secretPlain;
        }

        return PluginConfig.ReadPlain(Settings.Secret ?? "");
    }

    private void ApplySecretMask()
    {
        SecretBox.PasswordChar = _secretRevealed ? '\0' : '*';
        RevealIcon.IconSource = new FluentIconSource(_secretRevealed ? EyeGlyph : EyeOffGlyph) { FontSize = 20 };
        ToolTip.SetTip(RevealButton, _secretRevealed ? "隐藏明文" : "显示明文");
    }

    private void SecretBox_OnTextChanged(object? sender, TextChangedEventArgs e)
    {
        if (!IsEditingMode)
        {
            return;
        }

        var raw = SecretBox.Text ?? "";
        _secretPlain = SecretCipher.IsProtected(raw) ? raw : TotpHelper.NormalizeSecret(raw);
        HideEditError();
    }

    private void RevealButton_OnClick(object? sender, RoutedEventArgs e)
    {
        _secretRevealed = !_secretRevealed;
        ApplySecretMask();
        if (_secretRevealed)
        {
            SecretBox.CaretIndex = SecretBox.Text?.Length ?? 0;
        }

        SecretBox.Focus();
    }

    private async void CopySecret_OnClick(object? sender, RoutedEventArgs e)
    {
        await CopyTextAsync(ResolvePlainSecret());
    }

    private async void CopyOtpauthUri_OnClick(object? sender, RoutedEventArgs e)
    {
        var plain = ResolvePlainSecret();
        if (plain.Length == 0)
        {
            ShowEditError("当前密钥无法解密，请点击“重新生成密钥”。");
            return;
        }

        if (!TotpHelper.TryNormalizeSecret(plain, out var normalized, out var error))
        {
            ShowEditError(SecretCipher.IsProtected(plain)
                ? "密钥无效：请填写原始 Base32 密钥，不要粘贴加密后的文本。"
                : error);
            return;
        }

        _secretPlain = normalized;
        var otpauthSettings = new TotpAuthorizeSettings
        {
            Secret = normalized,
            Digits = Digits,
            Period = Period,
            Algorithm = Algorithm,
            AccountName = Settings.AccountName,
            Issuer = Settings.Issuer
        };
        await CopyTextAsync(TotpHelper.BuildOtpauthUri(otpauthSettings));
    }

    private void ConfirmRegenerate_OnClick(object? sender, RoutedEventArgs e)
    {
        _secretPlain = TotpHelper.GenerateSecret();
        Settings.Secret = SecretCipher.Protect(_secretPlain);
        SecretBox.Text = _secretPlain;
        _secretRevealed = false;
        ApplySecretMask();
        HideEditError();
        UpdateReadyCode();
    }

    private async Task CopyTextAsync(string text)
    {
        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
        if (clipboard != null)
        {
            await clipboard.SetTextAsync(text);
        }
    }

    private void CodeBox_OnTextChanged(object? sender, TextChangedEventArgs e)
    {
        if (IsEditingMode || _checking)
        {
            return;
        }

        CodeErrorText.IsVisible = false;

        var digits = TotpHelper.NormalizeCode(CodeBox.Text);
        if (digits.Length > Digits)
        {
            digits = digits[..Digits];
        }

        if (digits != (CodeBox.Text ?? ""))
        {
            CodeBox.Text = digits;
            CodeBox.CaretIndex = digits.Length;
            return;
        }

        if (digits.Length > 0)
        {
            ResetInvalidState();
        }

        if (digits.Length == Digits)
        {
            CheckCodeAsync();
        }
    }

    private void CodeBox_OnKeyDown(object? sender, KeyEventArgs e)
    {
        if (IsEditingMode || e.Key != Key.Enter)
        {
            return;
        }

        if (PluginConfig.DirectPassVerification)
        {
            e.Handled = true;
            CompleteAuthorize();
            return;
        }

        if (TotpHelper.NormalizeCode(CodeBox.Text).Length == Digits)
        {
            CheckCodeAsync();
        }
    }

    private async void CheckCodeAsync()
    {
        if (_checking)
        {
            return;
        }

        _checking = true;
        var input = CodeBox.Text ?? "";
        var success = false;
        var secretBroken = false;
        try
        {
            success = TotpHelper.Verify(input, ResolvePlainSecret(), Digits, Period, Algorithm,
                PluginConfig.GraceSeconds);
        }
        catch (FormatException)
        {
            secretBroken = true;
        }

        if (secretBroken)
        {
            CodeBox.Text = "";
            CodeErrorText.Text = "认证密钥无效，请重新设置";
            CodeErrorText.IsVisible = true;
            CodeBox.Classes.Set("invalid", true);
            _checking = false;
            return;
        }

        if (success)
        {
            _checking = false;
            CompleteAuthorize();
            return;
        }

        CodeBox.Text = "";
        CodeErrorText.Text = "验证码错误";
        CodeErrorText.IsVisible = true;
        CodeBox.Classes.Set("invalid", true);
        CodeBox.IsEnabled = false;
        await Task.Delay(RandomNumberGenerator.GetInt32(800, 2000));
        CodeBox.IsEnabled = true;
        CodeBox.Focus();
        _checking = false;
    }

    private void ResetInvalidState()
    {
        CodeBox.Classes.Set("invalid", false);
        CodeErrorText.IsVisible = false;
        TextBoxCompat.SetPlaceholder(CodeBox, "动态验证码...");
    }

    private void ShowEditError(string message)
    {
        ErrorText.Text = message;
        ErrorText.IsVisible = true;
    }

    private void HideEditError()
    {
        ErrorText.IsVisible = false;
    }

    public override bool ValidateAuthorizeSettings()
    {
        if (!IsEditingMode)
        {
            return true;
        }

        var input = SecretBox.Text ?? "";
        if (SecretCipher.IsProtected(input) && SecretCipher.TryUnprotect(input, out var decryptedInput))
        {
            input = decryptedInput;
        }

        if (!TotpHelper.TryNormalizeSecret(input, out var normalized, out var error))
        {
            ShowEditError(error);
            return false;
        }

        _secretPlain = normalized;
        Settings.Secret = SecretCipher.Protect(normalized);
        Settings.Digits = Digits;
        Settings.Period = Period;
        Settings.Algorithm = Algorithm;
        SecretBox.Text = normalized;
        HideEditError();
        return true;
    }
}
