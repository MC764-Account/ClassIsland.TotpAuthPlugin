using System.Security.Cryptography;
using Avalonia.Controls;
using Avalonia.Input;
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
    private DispatcherTimer? _countdownTimer;

    public TotpAuthorizeProvider()
    {
        InitializeComponent();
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
            SecretBox.Text = Settings.Secret;
            ApplySecretMask();
            return;
        }

        CodeBox.MaxLength = Digits;
        CodeBox.Watermark = $"{Digits} 位验证码";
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
    /// 首次进入编辑模式时生成一个随机密钥；如果已有密钥则保持不变。
    /// </summary>
    private void EnsureSecret()
    {
        if (string.IsNullOrWhiteSpace(Settings.Secret))
        {
            Settings.Secret = TotpHelper.GenerateSecret();
            return;
        }

        if (TotpHelper.TryNormalizeSecret(Settings.Secret, out var normalized, out _))
        {
            Settings.Secret = normalized;
        }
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

        Settings.Secret = TotpHelper.NormalizeSecret(SecretBox.Text);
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
        await CopyTextAsync(Settings.Secret);
    }

    private async void CopyOtpauthUri_OnClick(object? sender, RoutedEventArgs e)
    {
        if (!TotpHelper.TryNormalizeSecret(Settings.Secret, out var normalized, out var error))
        {
            ShowEditError(error);
            return;
        }

        Settings.Secret = normalized;
        await CopyTextAsync(TotpHelper.BuildOtpauthUri(Settings));
    }

    private void ConfirmRegenerate_OnClick(object? sender, RoutedEventArgs e)
    {
        Settings.Secret = TotpHelper.GenerateSecret();
        SecretBox.Text = Settings.Secret;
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
            success = TotpHelper.Verify(input, Settings.Secret, Digits, Period, Algorithm);
        }
        catch (FormatException)
        {
            secretBroken = true;
        }

        if (secretBroken)
        {
            CodeBox.Text = "";
            CodeBox.Watermark = "认证密钥无效，请重新设置";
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
        CodeBox.Watermark = "验证码不正确，请重试";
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
        CodeBox.Watermark = $"{Digits} 位验证码";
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

        Settings.Secret = normalized;
        Settings.Digits = Digits;
        Settings.Period = Period;
        Settings.Algorithm = Algorithm;
        SecretBox.Text = normalized;
        HideEditError();
        return true;
    }
}
