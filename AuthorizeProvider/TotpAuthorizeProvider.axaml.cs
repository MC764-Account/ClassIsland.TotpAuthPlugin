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
using ClassIsland.TotpAuthPlugin.Helpers;
using ClassIsland.TotpAuthPlugin.Models;

namespace ClassIsland.TotpAuthPlugin.AuthorizeProvider;

/// <summary>
/// 2FA（TOTP）认证提供方。
/// 编辑模式下显示密钥（默认打码，可手动显示明文）；验证模式下只显示一个验证码输入框。
/// </summary>
[AuthorizeProviderInfo("classisland.authProviders.totp", "2FA 验证器", "\ue72e")]
public partial class TotpAuthorizeProvider : AuthorizeProviderControlBase<TotpAuthorizeSettings>
{
    private static readonly IBrush GreenBrush = Brush.Parse("#2E7D32");
    private static readonly IBrush YellowBrush = Brush.Parse("#F2A93B");
    private static readonly IBrush RedBrush = Brush.Parse("#D93025");

    private bool _secretRevealed;
    private bool _checking;
    private string _secretPlain = "";
    private DispatcherTimer? _countdownTimer;

    public TotpAuthorizeProvider()
    {
        InitializeComponent();
        TextBoxCompat.SetPlaceholder(SecretBox, "2FA 密钥");
        TextBoxCompat.SetPlaceholder(CodeBox, "6 位验证码");
        Unloaded += (_, _) => StopCountdown();
    }

    private int Digits => Math.Clamp(Settings.Digits, 6, 10);

    private int Period => Math.Clamp(Settings.Period, 10, 120);

    private string Algorithm => TotpHelper.NormalizeAlgorithm(Settings.Algorithm);

    private void TotpAuthorizeProvider_OnLoaded(object sender, RoutedEventArgs e)
    {
        if (IsEditingMode)
        {
            EnsureSecret();
            SecretBox.Text = _secretPlain;
            ApplySecretMask();
            return;
        }

        CodeBox.MaxLength = Digits;
        TextBoxCompat.SetPlaceholder(CodeBox, $"{Digits} 位验证码");
        StartCountdown();
        var parentItem = this.FindAncestorOfType<ListBoxItem>();
        if (parentItem?.IsSelected == true)
        {
            CodeBox.Focus();
        }
    }

    /// <summary>
    /// 启动验证码有效期倒计时。
    /// </summary>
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

    /// <summary>
    /// 根据当前时间计算验证码剩余有效秒数，并刷新倒计时文本与进度条。
    /// </summary>
    private void UpdateCountdown()
    {
        if (IsEditingMode || !IsEffectivelyVisible)
        {
            return;
        }

        var periodMs = Period * 1000L;
        var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var remainMs = periodMs - nowMs % periodMs;
        var remaining = (int)Math.Ceiling(remainMs / 1000.0);

        var text = remaining.ToString();
        if (CountdownText.Text != text)
        {
            CountdownText.Text = text;
        }

        CountdownRing.Progress = (double)remainMs / periodMs;

        // 30~11 秒绿色，10~6 秒黄色，5 秒及以内红色
        var brush = remaining <= 5 ? RedBrush : remaining <= 10 ? YellowBrush : GreenBrush;
        CountdownRing.RingBrush = brush;
        CountdownText.Foreground = brush;
    }

    /// <summary>
    /// 读取并解密已保存的密钥；没有则生成一个，并保证设置里保存的是密文。
    /// </summary>
    private void EnsureSecret()
    {
        if (SecretCipher.IsProtected(Settings.Secret))
        {
            if (!SecretCipher.TryUnprotect(Settings.Secret, out var decrypted))
            {
                _secretPlain = "";
                ShowEditError("原密钥无法解密，请重新生成密钥。");
                return;
            }

            _secretPlain = decrypted;
        }
        else
        {
            // 兼容旧版本遗留的明文密钥
            _secretPlain = Settings.Secret;
        }

        if (TotpHelper.TryNormalizeSecret(_secretPlain, out var normalized, out _))
        {
            _secretPlain = normalized;
        }

        if (string.IsNullOrWhiteSpace(_secretPlain))
        {
            _secretPlain = TotpHelper.GenerateSecret();
        }

        Settings.Secret = SecretCipher.Protect(_secretPlain);
        HideEditError();
    }

    private void ApplySecretMask()
    {
        SecretBox.PasswordChar = _secretRevealed ? '\0' : '*';
        RevealButton.Content = _secretRevealed ? "隐藏" : "显示";
    }

    private void SecretBox_OnTextChanged(object? sender, TextChangedEventArgs e)
    {
        if (!IsEditingMode)
        {
            return;
        }

        _secretPlain = TotpHelper.NormalizeSecret(SecretBox.Text);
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
        await CopyTextAsync(_secretPlain);
    }

    private async void CopyOtpauthUri_OnClick(object? sender, RoutedEventArgs e)
    {
        if (!TotpHelper.TryNormalizeSecret(Settings.Secret, out var normalized, out var error))
        {
            ShowEditError(error);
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
    }

    private async Task CopyTextAsync(string text)
    {
        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
        if (clipboard != null)
        {
            await clipboard.SetTextAsync(text);
        }
    }

    /// <summary>
    /// 验证模式：输入框内容变化时自动清理并提交。
    /// </summary>
    private void CodeBox_OnTextChanged(object? sender, TextChangedEventArgs e)
    {
        if (IsEditingMode || _checking)
        {
            return;
        }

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
            success = TotpHelper.Verify(input, SecretCipher.UnprotectOrPlain(Settings.Secret), Digits, Period, Algorithm);
        }
        catch (FormatException)
        {
            secretBroken = true;
        }

        if (secretBroken)
        {
            CodeBox.Text = "";
            TextBoxCompat.SetPlaceholder(CodeBox, "认证密钥无效，请重新设置");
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
        TextBoxCompat.SetPlaceholder(CodeBox, "验证码不正确，请重试");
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
        TextBoxCompat.SetPlaceholder(CodeBox, $"{Digits} 位验证码");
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

    /// <summary>
    /// 编辑模式下点击“确定”时校验密钥是否可用。
    /// </summary>
    public override bool ValidateAuthorizeSettings()
    {
        if (!IsEditingMode)
        {
            return true;
        }

        if (!TotpHelper.TryNormalizeSecret(SecretBox.Text, out var normalized, out var error))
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
