namespace ServiceLib.Services.CoreConfig;

public partial class CoreConfigSingboxService
{
    private void ConvertGeo2Ruleset()
    {
        static void AddRuleSets(List<string> ruleSets, List<string>? rule_set)
        {
            if (rule_set != null)
            {
                ruleSets.AddRange(rule_set);
            }
        }
        const string geosite = "geosite";
        const string geoip = "geoip";
        var ruleSets = new List<string>();

        static void ConvertRules(IEnumerable<Rule4Sbox>? rules, List<string> ruleSets)
        {
            if (rules == null)
            {
                return;
            }

            foreach (var rule in rules)
            {
                if (rule.geosite is { Count: > 0 })
                {
                    rule.rule_set ??= [];
                    rule.rule_set.AddRange(rule.geosite.Select(t => $"{geosite}-{t}"));
                    rule.geosite = null;
                }
                if (rule.geoip is { Count: > 0 })
                {
                    rule.rule_set ??= [];
                    rule.rule_set.AddRange(rule.geoip.Select(t => $"{geoip}-{t}"));
                    rule.geoip = null;
                }
                AddRuleSets(ruleSets, rule.rule_set);

                if (rule.rules is { Count: > 0 })
                {
                    ConvertRules(rule.rules, ruleSets);
                }
            }
        }

        // Convert route and DNS geosite/geoip fields (including nested logical rules) to rule_set.
        ConvertRules(_coreConfig.route.rules, ruleSets);
        ConvertRules(_coreConfig.dns?.rules, ruleSets);
        foreach (var inbound in _coreConfig.inbounds.Where(i => i.type == "tun"))
        {
            AddRuleSets(ruleSets, inbound.route_exclude_address_set);
        }

        //load custom ruleset file
        List<Ruleset4Sbox> customRulesets = [];

        var routing = context.RoutingItem;
        if (routing.CustomRulesetPath4Singbox.IsNotEmpty())
        {
            var result = File.Exists(routing.CustomRulesetPath4Singbox)
                ? File.ReadAllText(routing.CustomRulesetPath4Singbox)
                : EmbedUtils.LoadResource(routing.CustomRulesetPath4Singbox);
            if (result.IsNotEmpty())
            {
                customRulesets = (JsonUtils.Deserialize<List<Ruleset4Sbox>>(result) ?? [])
                    .Where(t => t.tag != null)
                    .Where(t => t.type != null)
                    .Where(t => string.Equals(t.type, "inline", StringComparison.OrdinalIgnoreCase)
                        ? t.rules is { Count: > 0 }
                        : t.format != null)
                    .ToList();
            }
        }

        //Local srs files address
        var localSrss = context.LinuxTunOptions?.LocalSrssDir ?? Utils.GetBinPath("srss");
        var verifiedExcludeMap = context.LinuxTunOptions?.VerifiedExcludeRulesets;
        var verifiedExcludeHashes = context.LinuxTunOptions?.VerifiedExcludeRulesetHashes;
        var requiredStaticExcludeTags = context.LinuxTunOptions?.RouteExcludeAddressSet is { Count: > 0 } excludeList
            ? new HashSet<string>(excludeList, StringComparer.Ordinal)
            : null;

        //Add ruleset srs
        _coreConfig.route.rule_set = [];
        var containRemoteRuleset = false;
        foreach (var item in new HashSet<string>(ruleSets))
        {
            if (item.IsNullOrEmpty())
            { continue; }

            if (verifiedExcludeMap is not null && verifiedExcludeMap.TryGetValue(item, out var verifiedExcludeSet))
            {
                var clonedSet = JsonUtils.DeepCopy(verifiedExcludeSet);
                if (string.Equals(clonedSet.type, "local", StringComparison.OrdinalIgnoreCase))
                {
                    if (string.IsNullOrWhiteSpace(clonedSet.path) || !File.Exists(clonedSet.path))
                    {
                        throw new InvalidDataException($"Verified static TUN exclude rule-set snapshot disappeared before config generation: '{clonedSet.path}'");
                    }
                    if (verifiedExcludeHashes is not null
                        && verifiedExcludeHashes.TryGetValue(item, out var expectedSha256)
                        && !string.Equals(LinuxTunValidator.ComputeFileSha256Hex(clonedSet.path), expectedSha256, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidDataException($"Verified static TUN exclude rule-set snapshot failed SHA-256 check: '{clonedSet.path}'");
                    }
                }
                _coreConfig.route.rule_set.Add(clonedSet);
                continue;
            }

            if (requiredStaticExcludeTags?.Contains(item) == true)
            {
                throw new InvalidDataException($"Static TUN exclude rule-set '{item}' has no verified local/inline snapshot and must not fall back to remote download.");
            }

            var customRuleset = customRulesets.FirstOrDefault(t => t.tag != null && t.tag.Equals(item));
            if (customRuleset is null)
            {
                if (SrsFileHelper.TryGetManagedSrsPath(localSrss, item, out var pathSrs) && File.Exists(pathSrs))
                {
                    customRuleset = new()
                    {
                        type = "local",
                        format = "binary",
                        tag = item,
                        path = pathSrs,
                    };
                }
                else
                {
                    containRemoteRuleset = true;

                    var srsUrl = string.IsNullOrEmpty(_config.RoutingBasicItem.SrsSourceUrl)
                        ? Global.SingboxRulesetUrl
                        : _config.RoutingBasicItem.SrsSourceUrl;

                    customRuleset = new()
                    {
                        type = "remote",
                        format = "binary",
                        tag = item,
                        url = string.Format(srsUrl, item.StartsWith(geosite) ? geosite : geoip, item),
                        http_client = Global.SingboxSrsDownloadHttpClientTag,
                    };
                }
            }
            _coreConfig.route.rule_set.Add(customRuleset);
        }

        if (containRemoteRuleset)
        {
            _coreConfig.http_clients ??= [];
            _coreConfig.http_clients.Add(new()
            {
                tag = Global.SingboxSrsDownloadHttpClientTag,
                detour = Global.ProxyTag,
            });
        }
    }
}
