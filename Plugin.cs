using ClassIsland.Core.Abstractions;
using ClassIsland.Core.Attributes;
using ClassIsland.Core.Extensions.Registry;
using ClassIsland.TotpAuthPlugin.AuthorizeProvider;
using ClassIsland.TotpAuthPlugin.SettingsPages;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace ClassIsland.TotpAuthPlugin;

[PluginEntrance]
public class Plugin : PluginBase
{
    public override void Initialize(HostBuilderContext context, IServiceCollection services)
    {
        services.AddAuthorizeProvider<TotpAuthorizeProvider>();
        services.AddSettingsPage<DebugSettingsPage>();
    }
}
