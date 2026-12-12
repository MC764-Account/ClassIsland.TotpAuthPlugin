using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Threading;
using ClassIsland.Core.Abstractions.Controls;
using ClassIsland.Core.Attributes;
using ClassIsland.Core.Abstractions.Services.Management;
using ClassIsland.Core.Enums.SettingsWindow;
using ClassIsland.Shared;
using ClassIsland.Shared.Models.Management;
using ClassIsland.TotpAuthPlugin.Helpers;

namespace ClassIsland.TotpAuthPlugin.SettingsPages;

[SettingsPageInfo("classisland.totp.debug", "2FA 验证器调试", SettingsPageCategory.Debug)]
public partial class DebugSettingsPage : SettingsPageBase
{
    private bool _initializing = true;

    public DebugSettingsPage()
    {
        InitializeComponent();
        LoadOptions();
    }

    private void LoadOptions()
    {
        _initializing = true;
        DirectPassSwitch.IsChecked = PluginConfig.DirectPassVerification;
        var grace = PluginConfig.GraceSeconds;
        GraceSlider.Value = grace;
        GraceValueText.Text = $"{grace} 秒";
        _initializing = false;
        RefreshEncryptState();
    }

    private static ManagementCredentialConfig? CredentialConfig =>
        IAppHost.TryGetService<IManagementService>()?.CredentialConfig;

    private SecretAudit AuditAll()
    {
        var config = CredentialConfig;
        if (config is null)
        {
            return SecretAudit.Empty;
        }

        return CredentialSecretTool.Audit(config.UserCredential)
            .Add(CredentialSecretTool.Audit(config.AdminCredential));
    }

    private void RefreshEncryptState()
    {
        var config = CredentialConfig;
        var audit = AuditAll();

        EncryptSwitch.IsChecked = audit.AllProtected;

        if (audit.KeyCount > 0 && audit.Complete)
        {
            PluginConfig.PurgeLegacyKeyFile();
        }

        if (config is null)
        {
            EncryptButton.IsEnabled = false;
            DecryptButton.IsEnabled = false;
            EncryptStateItem.Description = "无法读取凭据配置。";
            return;
        }

        EncryptButton.IsEnabled = !audit.AllProtected;
        DecryptButton.IsEnabled = !audit.AllPlain;

        EncryptStateItem.Description = audit.KeyCount switch
        {
            0 => "凭据里还没有保存 2FA 密钥。",
            _ when audit.AllProtected => $"共 {audit.KeyCount} 条密钥，已全部加密。",
            _ when audit.AllPlain => $"共 {audit.KeyCount} 条密钥，当前为明文。",
            _ => $"共 {audit.KeyCount} 条密钥，其中 {audit.PlainCount} 条为明文。"
        };
    }

    private void EncryptButton_OnClick(object? sender, RoutedEventArgs e) => TransformSecrets(true);

    private void DecryptButton_OnClick(object? sender, RoutedEventArgs e) => TransformSecrets(false);

    private void TransformSecrets(bool protect)
    {
        var config = CredentialConfig;
        if (config is null)
        {
            return;
        }

        if (protect)
        {

            SecretCipher.EnsureMasterKey();
        }

        EncryptButton.IsEnabled = false;
        DecryptButton.IsEnabled = false;

        var error = "";
        if (!CredentialSecretTool.TryTransform(config.UserCredential, protect, out var user, out error) ||
            !CredentialSecretTool.TryTransform(config.AdminCredential, protect, out var admin, out error))
        {
            RefreshEncryptState();
            EncryptStateItem.Description = error;
            return;
        }

        config.UserCredential = user;
        config.AdminCredential = admin;

        RefreshEncryptState();
    }

    private async void DirectPassSwitch_OnIsCheckedChanged(object? sender, RoutedEventArgs e)
    {
        if (_initializing)
        {
            return;
        }

        var target = DirectPassSwitch.IsChecked == true;
        if (target == PluginConfig.DirectPassVerification)
        {
            return;
        }

        if (!target)
        {
            PluginConfig.DirectPassVerification = false;
            return;
        }

        SetDirectPassSilently(false);
        var confirmed = await PromptContinueAsync();
        if (!confirmed)
        {
            return;
        }

        SetDirectPassSilently(true);
        PluginConfig.DirectPassVerification = true;
    }

    private void GraceSlider_OnValueChanged(object? sender, RangeBaseValueChangedEventArgs e)
    {
        var value = (int)Math.Round(e.NewValue);
        GraceValueText.Text = $"{value} 秒";
        if (_initializing)
        {
            return;
        }

        PluginConfig.GraceSeconds = value;
    }

    private void SetDirectPassSilently(bool value)
    {
        _initializing = true;
        DirectPassSwitch.IsChecked = value;
        _initializing = false;
    }

    private async Task<bool> PromptContinueAsync()
    {
        var owner = TopLevel.GetTopLevel(this) as Window;

        var box = new TextBox
        {
            Width = 220,
            Height = 36,
            VerticalContentAlignment = VerticalAlignment.Center,
            HorizontalContentAlignment = HorizontalAlignment.Left,
            Padding = new Thickness(10, 4),
        };

        var dialog = new Window
        {
            SystemDecorations = SystemDecorations.None,
            CanResize = false,
            ShowInTaskbar = false,
            Topmost = true,
            SizeToContent = SizeToContent.WidthAndHeight,
            WindowStartupLocation = owner is null
                ? WindowStartupLocation.CenterScreen
                : WindowStartupLocation.CenterOwner,
            Content = new Border
            {
                Padding = new Thickness(12),
                CornerRadius = new CornerRadius(8),
                Child = box,
            },
        };

        box.KeyDown += (_, args) =>
        {
            if (args.Key == Key.Enter)
            {
                args.Handled = true;
                dialog.Close(box.Text?.Trim().ToLowerInvariant() == "continue");
            }
            else if (args.Key == Key.Escape)
            {
                args.Handled = true;
                dialog.Close(false);
            }
        };

        dialog.Opened += (_, _) => Dispatcher.UIThread.Post(() => box.Focus(), DispatcherPriority.Input);

        var result = owner is null
            ? false
            : await dialog.ShowDialog<bool>(owner);
        return result;
    }
}
