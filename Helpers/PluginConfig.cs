using ClassIsland.Core;

namespace ClassIsland.TotpAuthPlugin.Helpers;

public static class PluginConfig
{
    private static readonly object SyncRoot = new();
    private static bool _loaded;
    private static bool _directPass;
    private static int _graceSeconds;

    private static string ConfigDirectory => CommonDirectories.AppConfigPath;

    public static string SettingsPath =>
        Path.Combine(ConfigDirectory, "totp-auth.conf");

    private static string LegacyKeyPath =>
        Path.Combine(ConfigDirectory, "totp-auth.key");

    public static bool DirectPassVerification
    {
        get
        {
            EnsureLoaded();
            return _directPass;
        }
        set
        {
            EnsureLoaded();
            if (_directPass == value)
            {
                return;
            }

            _directPass = value;
            SaveSettings();
        }
    }

    public static int GraceSeconds
    {
        get
        {
            EnsureLoaded();
            return _graceSeconds;
        }
        set
        {
            EnsureLoaded();
            var clamped = Math.Clamp(value, 0, 30);
            if (_graceSeconds == clamped)
            {
                return;
            }

            _graceSeconds = clamped;
            SaveSettings();
        }
    }

    public static string ReadPlain(string value)
    {
        if (value.Length == 0)
        {
            return "";
        }

        if (SecretCipher.IsProtected(value))
        {
            return SecretCipher.TryUnprotect(value, out var plain) ? plain : "";
        }

        return value;
    }

    public static bool TryTakeLegacySecret(int preferredIndex, out string value)
    {
        value = "";
        lock (SyncRoot)
        {
            try
            {
                if (!File.Exists(LegacyKeyPath))
                {
                    return false;
                }

                var entries = new SortedDictionary<int, string>();
                foreach (var line in File.ReadAllLines(LegacyKeyPath))
                {
                    var digits = 0;
                    while (digits < line.Length && char.IsAsciiDigit(line[digits]))
                    {
                        digits++;
                    }

                    if (digits <= 0 || digits >= line.Length || line[digits] != ':')
                    {
                        continue;
                    }

                    if (int.TryParse(line[..digits], out var index) && index > 0)
                    {
                        entries[index] = line[(digits + 1)..].Trim();
                    }
                }

                if (entries.Count == 0)
                {
                    return false;
                }

                var target = preferredIndex > 0 && entries.ContainsKey(preferredIndex)
                    ? preferredIndex
                    : entries.Count == 1
                        ? entries.Keys.First()
                        : 0;
                if (target == 0)
                {
                    return false;
                }

                value = entries[target];
                entries.Remove(target);
                if (entries.Count == 0)
                {

                    File.Delete(LegacyKeyPath);
                }
                else
                {
                    File.WriteAllLines(LegacyKeyPath, entries.Select(p => $"{p.Key}:{p.Value}"));
                }

                return value.Length > 0;
            }
            catch
            {
                value = "";
                return false;
            }
        }
    }

    public static void PurgeLegacyKeyFile()
    {
        lock (SyncRoot)
        {
            try
            {
                if (File.Exists(LegacyKeyPath))
                {
                    File.Delete(LegacyKeyPath);
                }
            }
            catch
            {

            }
        }
    }

    private static void EnsureLoaded()
    {
        lock (SyncRoot)
        {
            if (_loaded)
            {
                return;
            }

            _loaded = true;
            try
            {
                Directory.CreateDirectory(ConfigDirectory);
                if (!File.Exists(SettingsPath))
                {
                    return;
                }

                foreach (var line in File.ReadAllLines(SettingsPath))
                {
                    var parts = line.Split('=', 2);
                    if (parts.Length != 2)
                    {
                        continue;
                    }

                    var key = parts[0].Trim();
                    var value = parts[1].Trim();
                    if (key.Equals("directPass", StringComparison.OrdinalIgnoreCase))
                    {
                        _directPass = value.Equals("true", StringComparison.OrdinalIgnoreCase);
                    }
                    else if (key.Equals("grace", StringComparison.OrdinalIgnoreCase))
                    {
                        _graceSeconds = int.TryParse(value, out var grace) ? Math.Clamp(grace, 0, 30) : 0;
                    }
                }
            }
            catch
            {

            }
        }
    }

    private static void SaveSettings()
    {
        lock (SyncRoot)
        {
            try
            {
                Directory.CreateDirectory(ConfigDirectory);
                var lines = new List<string>
                {
                    $"directPass={(_directPass ? "true" : "false")}",
                    $"grace={_graceSeconds}"
                };
                var temp = SettingsPath + ".tmp";
                File.WriteAllLines(temp, lines);
                File.Move(temp, SettingsPath, true);
            }
            catch
            {

            }
        }
    }
}
