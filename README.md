# 2FA 验证器

为 ClassIsland 的认证系统增加一种 **2FA（TOTP 动态验证码）** 认证方式，可以用手机上的 Google Authenticator、Microsoft Authenticator、1Password 等验证器应用完成身份验证。

* 当前版本：2.1.3.2
* 适用版本：ClassIsland 2.1.0.1（.NET 8 + Avalonia 11，插件 apiVersion 2.1.0.1）

## 使用方式

1. 打开 设置 → 密码保护设置。
2. 在 用户认证方式 或 管理员认证方式 旁点击 添加 ，然后选择吧添加 2FA 验证器 。
3. 添加或生成一个随机密钥
4. 点 确定 保存。

## 目录结构

```
ClassIsland.TotpAuthPlugin
├─ Plugin.cs
├─ ClassIsland.TotpAuthPlugin.csproj
├─ manifest.yml
├─ Models/TotpAuthorizeSettings.cs
├─ Helpers/TotpHelper.cs
├─ Helpers/SecretCipher.cs
├─ AuthorizeProvider/
│  ├─ TotpAuthorizeProvider.axaml
│  ├─ TotpAuthorizeProvider.axaml.cs
│  └─ CountdownRing.cs
├─ README.md
├─ LICENSE
├─ icon.png

```

