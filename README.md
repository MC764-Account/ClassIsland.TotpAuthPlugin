# 2FA 验证器（ClassIsland 插件）

为 ClassIsland 2.1 的认证系统增加一种 **2FA（TOTP 动态验证码）** 认证方式，
可以用手机上的 Google Authenticator、Microsoft Authenticator、1Password 等验证器应用完成身份验证。

- 当前版本：2.0.0.0
- 适用版本：ClassIsland 2.1.0.1（插件 apiVersion 2.1.0.0，编译用 PluginSdk 2.1.0.1，目标框架 net8.0）
- 依赖：无（TOTP 与 Base32 均由插件自身实现，符合 RFC 6238 / RFC 4648）

## 使用方式

1. 打开「设置 → 集控凭据设置」（或不接入集控服务器时，在需要密码的功能里点“设置凭据”）。
2. 在「用户认证方式」或「管理员认证方式」旁点击「+ 添加…」，选择「2FA 验证器」。
3. 添加后会生成一个随机密钥，**默认以 `*` 打码显示**：
   - 点「显示」可查看明文，再点「隐藏」重新打码；
   - 点「复制」把密钥复制到剪贴板；
   - 点「复制 otpauth 链接」可直接粘贴到支持链接导入的验证器应用；
   - 点「重新生成密钥」会换一个新的密钥（旧密钥随即失效）。
4. 在手机验证器应用中手动输入该密钥（账户名、发行方默认 ClassIsland，6 位、30 秒、SHA1），
   或粘贴 otpauth 链接导入。
5. 点「确定」保存后，以后触发需要认证的操作时，**界面是一个验证码输入框，右侧带有效期倒计时**：
   输入验证器应用里当前的 6 位数字即可，输满 6 位自动验证，也可以按回车提交。
   右侧是一个 Authenticator 风格的圆环倒计时：中间是剩余秒数，外圈以 60fps 平滑收缩（每 16ms 刷新，动画连续不跳帧）；
   30～11 秒为绿色，10～6 秒变黄色，5 秒及以内变红色，颜色切换有 0.25 秒渐变过渡，归零后自动刷新成下一组验证码。
   验证码错误时输入框会清空并短暂锁定，防止暴力尝试。

> 允许 ±1 个 30 秒时间步长的时钟偏差，手机和电脑时间差在 30 秒内都能通过。

## 安全提示

ClassIsland 的凭据是一段 Base64 编码的 JSON 字符串，2FA 密钥以明文形式保存在其中
（和使用密码认证时保存加盐哈希的方式一致，都是“凭据字符串即秘密”的模型）。
因此不要把这个凭据字符串发给别人；如果需要更高安全性，可以给凭据加上系统级文件保护，
或者配合集控服务器统一下发凭据。

## 目录结构

```
ClassIsland.TotpAuthPlugin
├─ Plugin.cs                             插件入口，注册认证提供方
├─ manifest.yml                         插件清单
├─ Models/TotpAuthorizeSettings.cs      认证设置（密钥、位数、周期、算法）
├─ Helpers/TotpHelper.cs                TOTP 与 Base32 实现
├─ AuthorizeProvider/
│  ├─ TotpAuthorizeProvider.axaml       界面：编辑模式显示密钥 / 验证模式是输入框 + 圆环倒计时
│  ├─ TotpAuthorizeProvider.axaml.cs    交互逻辑
│  └─ CountdownRing.cs                  圆环倒计时绘制（自绘弧线，无第三方依赖）
└─ icon.png                             插件图标
```

## 自己编译

需要 .NET 8 或更高版本的 SDK（工程目标框架为 `net8.0`，与 ClassIsland 2.1.0.1 的运行时一致）。

```bash
dotnet build -c Release
```

产物在 `bin/Release/net8.0/`，把整个目录打成 zip 并改名为 `.cipx`，即为可分发的插件包；
也可以直接把该目录当作插件目录，用 `ClassIsland.exe -epp <目录>` 加载调试。
