using System.Globalization;

namespace ServiceLib.Models.CoreConfigs;

/// <summary>
///     Immutable validated snapshot of Linux sing-box TUN auto_redirect and kernel-bypass options.
///     Populated only when Linux + sing-box main core + TUN enabled + no independent pre-socks core.
/// </summary>
public sealed record LinuxTunOptions
{
    public List<string>? IncludeInterface { get; init; }
    public List<string>? IncludeMacAddress { get; init; }
    public List<string>? RouteExcludeAddressSet { get; init; }
    public List<Rule4Sbox>? PreMatchBypassRules { get; init; }
    public string? BridgeNotifySocketPath { get; init; }
    public string? LocalSrssDir { get; init; }
}

public static partial class LinuxTunValidator
{
    public const string DefaultBridgeNotifySocketPath = "/run/v2rayn-bridge/notify.sock";
    public const string BridgeNotifySocketEnvVar = "V2RAYN_LINUX_BRIDGE_NOTIFY_SOCKET";

    private static readonly Version _minMacFilterVersion = new(1, 14);
    private static readonly ConcurrentDictionary<string, (DateTime LastWriteUtc, Version? ParsedVersion)> _versionCache = new(StringComparer.Ordinal);

    [GeneratedRegex(@"sing-box\s+version\s+v?(?<maj>\d+)\.(?<min>\d+)(?:\.(?<pat>\d+))?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SingboxVersionRegex();

    [GeneratedRegex(@"^[0-9a-fA-F]{2}(?:[:\-][0-9a-fA-F]{2}){5}$", RegexOptions.CultureInvariant)]
    private static partial Regex MacAddressRegex();

    public static CoreConfigContext ValidateAndBuildSnapshot(
        CoreConfigContext context,
        NodeValidatorResult validatorResult,
        bool hasIndependentPreCore,
        Version? singboxVersionOverride = null,
        string? localSrssDirOverride = null)
    {
        var tun = context.AppConfig.TunModeItem;
        if (!context.IsLinux || !tun.EnableTun || !tun.AutoRedirect)
        {
            return context with { LinuxTunOptions = null };
        }

        if (hasIndependentPreCore
            || !context.IsTunEnabled
            || context.RunCoreType != ECoreType.sing_box
            || context.Node.ConfigType == EConfigType.Custom)
        {
            validatorResult.Warnings.Add(LinuxAutoRedirectTexts.MsgAutoRedirectSkippedPreCore);
            return context with { LinuxTunOptions = null };
        }

        if (TryDetectRoutingMarkConflict(context, out var markConflictSource))
        {
            validatorResult.Errors.Add(LinuxAutoRedirectTexts.MsgAutoRedirectRoutingMarkConflict(markConflictSource!));
            return context with { LinuxTunOptions = null };
        }

        if (context.FullConfigTemplate is { Enabled: true } && !context.FullConfigTemplate.TunConfig.IsNullOrEmpty())
        {
            validatorResult.Warnings.Add(LinuxAutoRedirectTexts.MsgAutoRedirectFullTemplateWarning);
            return context with { LinuxTunOptions = null };
        }

        if (!tun.AutoRoute)
        {
            validatorResult.Errors.Add(LinuxAutoRedirectTexts.MsgAutoRedirectRequiresAutoRoute);
        }

        if (!TryNormalizeInterfaces(tun.IncludeInterface, out var includeInterfaces, out var ifError))
        {
            validatorResult.Errors.Add(ifError!);
        }

        if (!TryNormalizeMacAddresses(tun.IncludeMacAddress, out var includeMacs, out var macError))
        {
            validatorResult.Errors.Add(macError!);
        }
        else if (includeMacs is { Count: > 0 })
        {
            ValidateSingboxMacCapability(singboxVersionOverride, validatorResult);
        }

        if (!TryValidateRouteExcludeAddressSets(
                tun.RouteExcludeAddressSet,
                context.RoutingItem,
                localSrssDirOverride,
                out var excludeSets,
                out var setError))
        {
            validatorResult.Errors.Add(setError!);
        }

        var dnsHijackEnabled = !string.Equals(tun.DnsMode, "disabled", StringComparison.OrdinalIgnoreCase);
        if (!TryBuildPreMatchBypassRules(
                tun.PreMatchBypassRules,
                dnsHijackEnabled,
                context.RoutingItem,
                out var bypassRules,
                validatorResult.Warnings,
                out var bypassError))
        {
            validatorResult.Errors.Add(bypassError!);
        }

        if (!TryNormalizeBridgeSocketPath(tun.BridgeNotifySocketPath, out var socketPath, out var socketError))
        {
            validatorResult.Errors.Add(socketError!);
        }

        if (!validatorResult.Success)
        {
            return context with { LinuxTunOptions = null };
        }

        return context with
        {
            LinuxTunOptions = new LinuxTunOptions
            {
                IncludeInterface = includeInterfaces,
                IncludeMacAddress = includeMacs,
                RouteExcludeAddressSet = excludeSets,
                PreMatchBypassRules = bypassRules,
                BridgeNotifySocketPath = socketPath,
                LocalSrssDir = localSrssDirOverride,
            },
        };
    }

    public static bool TryNormalizeBridgeSocketPath(string? rawPath, out string? normalizedPath, out string? error)
    {
        normalizedPath = null;
        error = null;
        var trimmed = rawPath?.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return true;
        }

        if (!trimmed.StartsWith('/')
            || trimmed.Contains('\0')
            || Encoding.UTF8.GetByteCount(trimmed) > 100)
        {
            error = LinuxAutoRedirectTexts.MsgInvalidBridgeNotifySocketPath(trimmed);
            return false;
        }

        normalizedPath = trimmed;
        return true;
    }

    public static List<string>? SplitTokens(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var list = raw
            .Split([',', '，', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(s => !string.IsNullOrEmpty(s))
            .ToList();

        return list.Count > 0 ? list : null;
    }

    public static bool TryNormalizeInterfaces(IEnumerable<string>? raw, out List<string>? normalized, out string? error)
    {
        normalized = null;
        error = null;
        if (raw is null)
        {
            return true;
        }

        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in raw)
        {
            var token = item?.Trim();
            if (string.IsNullOrEmpty(token))
            {
                continue;
            }

            if (!IsValidLinuxInterfaceName(token))
            {
                error = LinuxAutoRedirectTexts.MsgInvalidIncludeInterface(token);
                return false;
            }

            if (seen.Add(token))
            {
                result.Add(token);
            }
        }

        normalized = result.Count > 0 ? result : null;
        return true;
    }

    public static bool IsValidLinuxInterfaceName(string name)
    {
        if (string.IsNullOrEmpty(name) || name is "." or "..")
        {
            return false;
        }

        var byteLen = Encoding.UTF8.GetByteCount(name);
        if (byteLen is < 1 or > 15)
        {
            return false;
        }

        foreach (var ch in name)
        {
            if (char.IsWhiteSpace(ch) || char.IsControl(ch) || ch is '/' or ':')
            {
                return false;
            }
        }

        return true;
    }

    public static bool TryNormalizeMacAddresses(IEnumerable<string>? raw, out List<string>? normalized, out string? error)
    {
        normalized = null;
        error = null;
        if (raw is null)
        {
            return true;
        }

        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in raw)
        {
            var token = item?.Trim();
            if (string.IsNullOrEmpty(token))
            {
                continue;
            }

            if (!TryNormalizeUnicastMac(token, out var canonical))
            {
                error = LinuxAutoRedirectTexts.MsgInvalidIncludeMacAddress(token);
                return false;
            }

            if (seen.Add(canonical))
            {
                result.Add(canonical);
            }
        }

        normalized = result.Count > 0 ? result : null;
        return true;
    }

    public static bool TryNormalizeUnicastMac(string raw, out string canonical)
    {
        canonical = string.Empty;
        if (string.IsNullOrWhiteSpace(raw) || !MacAddressRegex().IsMatch(raw))
        {
            return false;
        }

        Span<byte> octets = stackalloc byte[6];
        var parts = raw.Split([':', '-']);
        if (parts.Length != 6)
        {
            return false;
        }

        var allZero = true;
        for (var i = 0; i < 6; i++)
        {
            if (!byte.TryParse(parts[i], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var b))
            {
                return false;
            }
            octets[i] = b;
            if (b != 0)
            {
                allZero = false;
            }
        }

        // Reject all-zero and multicast/broadcast MACs (I/G bit is LSB of first octet).
        if (allZero || (octets[0] & 0x01) != 0)
        {
            return false;
        }

        canonical = $"{octets[0]:x2}:{octets[1]:x2}:{octets[2]:x2}:{octets[3]:x2}:{octets[4]:x2}:{octets[5]:x2}";
        return true;
    }

    public static bool TryValidateRouteExcludeAddressSets(
        IEnumerable<string>? rawTags,
        RoutingItem? routingItem,
        string? localSrssDirOverride,
        out List<string>? normalizedTags,
        out string? error)
    {
        normalizedTags = null;
        error = null;
        if (rawTags is null)
        {
            return true;
        }

        var tokens = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in rawTags)
        {
            var tag = raw?.Trim();
            if (string.IsNullOrEmpty(tag))
            {
                continue;
            }
            if (seen.Add(tag))
            {
                tokens.Add(tag);
            }
        }

        if (tokens.Count == 0)
        {
            return true;
        }

        var customRulesets = LoadCustomRulesets(routingItem);
        var localSrssDir = localSrssDirOverride ?? Utils.GetBinPath("srss");

        foreach (var tag in tokens)
        {
            if (tag.Contains('/') || tag.Contains('\\') || tag.Contains(':')
                || tag.EndsWith(".srs", StringComparison.OrdinalIgnoreCase)
                || tag.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                error = LinuxAutoRedirectTexts.MsgInvalidRouteExcludeAddressSet(
                    tag,
                    "expected a rule-set tag, not a file path, CIDR, or prefix expression");
                return false;
            }

            if (IPAddress.TryParse(tag, out _) || tag.StartsWith("geosite", StringComparison.OrdinalIgnoreCase))
            {
                error = LinuxAutoRedirectTexts.MsgInvalidRouteExcludeAddressSet(
                    tag,
                    "GeoSite or raw IP/domain cannot be used in route_exclude_address_set");
                return false;
            }

            var custom = customRulesets.FirstOrDefault(r => string.Equals(r.tag, tag, StringComparison.Ordinal));
            if (custom is not null)
            {
                if (!IsVerifiedIpCustomRuleset(custom, out var customReason))
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidRouteExcludeAddressSet(tag, customReason);
                    return false;
                }
                continue;
            }

            if (!SrsFileHelper.TryGetManagedSrsPath(localSrssDir, tag, out var srsPath) || !File.Exists(srsPath))
            {
                error = LinuxAutoRedirectTexts.MsgInvalidRouteExcludeAddressSet(
                    tag,
                    "tag is neither defined in custom rule-sets nor present as a verified local .srs file");
                return false;
            }
        }

        normalizedTags = tokens;
        return true;
    }

    private static List<Ruleset4Sbox> LoadCustomRulesets(RoutingItem? routingItem)
    {
        if (routingItem is null || routingItem.CustomRulesetPath4Singbox.IsNullOrEmpty())
        {
            return [];
        }

        var content = File.Exists(routingItem.CustomRulesetPath4Singbox)
            ? File.ReadAllText(routingItem.CustomRulesetPath4Singbox)
            : EmbedUtils.LoadResource(routingItem.CustomRulesetPath4Singbox);
        if (content.IsNullOrEmpty())
        {
            return [];
        }

        return (JsonUtils.Deserialize<List<Ruleset4Sbox>>(content) ?? [])
            .Where(t => !string.IsNullOrEmpty(t.tag) && !string.IsNullOrEmpty(t.type))
            .ToList();
    }

    private static bool IsVerifiedIpCustomRuleset(Ruleset4Sbox ruleset, out string reason)
    {
        reason = string.Empty;
        if (string.Equals(ruleset.type, "inline", StringComparison.OrdinalIgnoreCase))
        {
            if (ruleset.rules is not { Count: > 0 })
            {
                reason = "inline rule-set has no rules";
                return false;
            }

            var hasIpCidr = false;
            foreach (var r in ruleset.rules)
            {
                if (r.domain is { Count: > 0 }
                    || r.domain_suffix is { Count: > 0 }
                    || r.domain_keyword is { Count: > 0 }
                    || r.domain_regex is { Count: > 0 }
                    || r.geosite is { Count: > 0 })
                {
                    reason = "inline rule-set contains domain rules, which cannot be used in route_exclude_address_set";
                    return false;
                }

                if (r.ip_cidr is { Count: > 0 })
                {
                    foreach (var cidr in r.ip_cidr)
                    {
                        if (!TryParseNonWildcardCidr(cidr, allowWildcard: false, out _))
                        {
                            reason = $"invalid or wildcard ip_cidr '{cidr}' in inline rule-set";
                            return false;
                        }
                    }
                    hasIpCidr = true;
                }
            }

            if (!hasIpCidr)
            {
                reason = "inline rule-set does not contain any ip_cidr entries";
                return false;
            }

            return true;
        }

        if (string.Equals(ruleset.type, "local", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(ruleset.format) || string.IsNullOrWhiteSpace(ruleset.path))
            {
                reason = "local rule-set is missing format or path";
                return false;
            }

            var resolvedPath = File.Exists(ruleset.path) ? ruleset.path : Utils.GetConfigPath(ruleset.path);
            if (!File.Exists(resolvedPath))
            {
                reason = $"local rule-set file not found: '{ruleset.path}'";
                return false;
            }

            return true;
        }

        reason = $"rule-set type '{ruleset.type}' is not supported for static TUN kernel exclusion (use verified local or inline IP rule-sets)";
        return false;
    }

    public static bool TryBuildPreMatchBypassRules(
        IEnumerable<TunPreMatchBypassItem>? items,
        bool dnsHijackEnabled,
        RoutingItem? routingItem,
        out List<Rule4Sbox>? rules,
        List<string>? warnings,
        out string? error)
    {
        rules = null;
        error = null;
        if (items is null)
        {
            return true;
        }

        var hasUdp443BlockRule = HasEnabledUdp443BlockRule(routingItem);
        var built = new List<Rule4Sbox>();
        var idx = 0;

        foreach (var item in items)
        {
            idx++;
            if (item is null || !item.Enabled)
            {
                continue;
            }

            // 1. Explicit transport protocol (tcp / udp)
            var networks = new List<string>();
            foreach (var rawNet in item.Network ?? [])
            {
                var net = rawNet?.Trim().ToLowerInvariant();
                if (string.IsNullOrEmpty(net))
                {
                    continue;
                }
                if (net is not ("tcp" or "udp"))
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: unsupported network '{rawNet}' (only tcp/udp allowed)");
                    return false;
                }
                if (!networks.Contains(net, StringComparer.Ordinal))
                {
                    networks.Add(net);
                }
            }
            if (networks.Count == 0)
            {
                error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: explicit network (tcp or udp) is required");
                return false;
            }

            // 2. Explicit non-wildcard target IP CIDR(s)
            var dstCidrs = new List<string>();
            foreach (var rawCidr in item.IpCidr ?? [])
            {
                var token = rawCidr?.Trim();
                if (string.IsNullOrEmpty(token))
                {
                    continue;
                }
                if (!TryParseNonWildcardCidr(token, allowWildcard: false, out var normalizedCidr))
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: invalid or wildcard target ip_cidr '{token}'");
                    return false;
                }
                if (!dstCidrs.Contains(normalizedCidr, StringComparer.Ordinal))
                {
                    dstCidrs.Add(normalizedCidr);
                }
            }
            if (dstCidrs.Count == 0)
            {
                error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: at least one explicit target ip_cidr is required");
                return false;
            }

            // 3. Optional source_ip_cidr
            List<string>? srcCidrs = null;
            foreach (var rawSrc in item.SourceIpCidr ?? [])
            {
                var token = rawSrc?.Trim();
                if (string.IsNullOrEmpty(token))
                {
                    continue;
                }
                if (!TryParseNonWildcardCidr(token, allowWildcard: false, out var normalizedSrc))
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: invalid or wildcard source_ip_cidr '{token}'");
                    return false;
                }
                srcCidrs ??= [];
                if (!srcCidrs.Contains(normalizedSrc, StringComparer.Ordinal))
                {
                    srcCidrs.Add(normalizedSrc);
                }
            }

            // 4. Explicit destination port(s) or port_range(s)
            var ports = new List<int>();
            foreach (var p in item.Port ?? [])
            {
                if (p is < 1 or > 65535)
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: invalid port '{p}'");
                    return false;
                }
                if (dnsHijackEnabled && p == 53)
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: port 53 cannot be bypassed before hijack-dns");
                    return false;
                }
                if (!ports.Contains(p))
                {
                    ports.Add(p);
                }
            }

            var portRanges = new List<string>();
            var covers443 = ports.Contains(443);
            foreach (var rawRange in item.PortRange ?? [])
            {
                var token = rawRange?.Trim();
                if (string.IsNullOrEmpty(token))
                {
                    continue;
                }
                if (!TryNormalizePortRange(token, out var startPort, out var endPort, out var normalizedRange))
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: invalid port_range '{token}'");
                    return false;
                }
                if (dnsHijackEnabled && 53 >= startPort && 53 <= endPort)
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: port_range '{token}' covers DNS port 53");
                    return false;
                }
                if (443 >= startPort && 443 <= endPort)
                {
                    covers443 = true;
                }
                if (!portRanges.Contains(normalizedRange, StringComparer.Ordinal))
                {
                    portRanges.Add(normalizedRange);
                }
            }

            if (ports.Count == 0 && portRanges.Count == 0)
            {
                error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: explicit port or port_range is required");
                return false;
            }

            if (hasUdp443BlockRule && covers443 && networks.Contains("udp", StringComparer.Ordinal))
            {
                warnings?.Add(LinuxAutoRedirectTexts.MsgPreMatchBypassShadowsRuleWarning($"rule #{idx} includes UDP 443 while routing blocks UDP 443"));
            }

            built.Add(new Rule4Sbox
            {
                inbound = ["tun"],
                network = networks,
                clash_mode = nameof(ERuleMode.Rule),
                source_ip_cidr = srcCidrs,
                ip_cidr = dstCidrs,
                port = ports.Count > 0 ? ports : null,
                port_range = portRanges.Count > 0 ? portRanges : null,
                action = "bypass",
                outbound = item.DirectFallback ? Global.DirectTag : null,
            });
        }

        rules = built.Count > 0 ? built : null;
        return true;
    }

    public static bool TryParsePreMatchBypassText(
        string? text,
        out List<TunPreMatchBypassItem>? items,
        out string? error,
        bool dnsHijackEnabled = true)
    {
        items = null;
        error = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            return true;
        }

        var result = new List<TunPreMatchBypassItem>();
        var lines = text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        var lineNo = 0;
        foreach (var rawLine in lines)
        {
            lineNo++;
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            var segments = line.Split('|', StringSplitOptions.TrimEntries);
            if (segments.Length is < 3 or > 5)
            {
                error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule(
                    $"line {lineNo}: expected 'proto|dst_cidrs|ports[|src=src_cidrs][|direct]'");
                return false;
            }

            var networks = segments[0].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
            var dstCidrs = segments[1].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
            var ports = new List<int>();
            var portRanges = new List<string>();
            foreach (var portToken in segments[2].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (portToken.Contains('-') || portToken.Contains(':'))
                {
                    portRanges.Add(portToken);
                }
                else if (int.TryParse(portToken, NumberStyles.None, CultureInfo.InvariantCulture, out var p))
                {
                    ports.Add(p);
                }
                else
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"line {lineNo}: invalid port token '{portToken}'");
                    return false;
                }
            }

            List<string>? srcCidrs = null;
            var directFallback = false;
            for (var i = 3; i < segments.Length; i++)
            {
                var opt = segments[i];
                if (string.IsNullOrEmpty(opt))
                {
                    continue;
                }
                if (opt.StartsWith("src=", StringComparison.OrdinalIgnoreCase))
                {
                    srcCidrs = opt[4..].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
                }
                else if (opt.Equals("direct", StringComparison.OrdinalIgnoreCase)
                         || opt.Equals("outbound=direct", StringComparison.OrdinalIgnoreCase))
                {
                    directFallback = true;
                }
                else
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"line {lineNo}: unknown option '{opt}'");
                    return false;
                }
            }

            result.Add(new TunPreMatchBypassItem
            {
                Enabled = true,
                Network = networks,
                IpCidr = dstCidrs,
                Port = ports.Count > 0 ? ports : null,
                PortRange = portRanges.Count > 0 ? portRanges : null,
                SourceIpCidr = srcCidrs,
                DirectFallback = directFallback,
            });
        }

        if (!TryBuildPreMatchBypassRules(result, dnsHijackEnabled, routingItem: null, out _, warnings: null, out error))
        {
            return false;
        }

        items = result.Count > 0 ? result : null;
        return true;
    }

    public static string FormatPreMatchBypassText(IEnumerable<TunPreMatchBypassItem>? items)
    {
        if (items is null)
        {
            return string.Empty;
        }

        var sb = new StringBuilder();
        foreach (var item in items)
        {
            if (item is null || !item.Enabled)
            {
                continue;
            }

            var nets = string.Join(",", item.Network ?? []);
            var dsts = string.Join(",", item.IpCidr ?? []);
            var portTokens = new List<string>();
            if (item.Port is { Count: > 0 })
            {
                portTokens.AddRange(item.Port.Select(p => p.ToString(CultureInfo.InvariantCulture)));
            }
            if (item.PortRange is { Count: > 0 })
            {
                portTokens.AddRange(item.PortRange.Select(r => r.Replace(':', '-')));
            }

            if (sb.Length > 0)
            {
                sb.AppendLine();
            }
            sb.Append(nets).Append('|').Append(dsts).Append('|').Append(string.Join(",", portTokens));
            if (item.SourceIpCidr is { Count: > 0 })
            {
                sb.Append("|src=").Append(string.Join(",", item.SourceIpCidr));
            }
            if (item.DirectFallback)
            {
                sb.Append("|direct");
            }
        }

        return sb.ToString();
    }

    public static bool TryDetectRoutingMarkConflict(CoreConfigContext context, out string? source)
    {
        source = null;

        foreach (var (indexId, rawJson) in context.CustomOutboundContent)
        {
            if (string.IsNullOrWhiteSpace(rawJson))
            {
                continue;
            }

            var node = JsonUtils.ParseJson(rawJson);
            if (JsonContainsProperty(node, "routing_mark"))
            {
                source = $"custom outbound ({indexId}) routing_mark";
                return true;
            }
        }

        if (context.FullConfigTemplate is { Enabled: true } && !context.FullConfigTemplate.TunConfig.IsNullOrEmpty())
        {
            try
            {
                var tpl = JsonNode.Parse(context.FullConfigTemplate.TunConfig) as JsonObject;
                if (tpl?["route"] is JsonObject routeObj && routeObj["default_mark"] is not null)
                {
                    source = "full TUN template route.default_mark";
                    return true;
                }
                if (JsonContainsProperty(tpl?["outbounds"], "routing_mark")
                    || JsonContainsProperty(tpl?["endpoints"], "routing_mark"))
                {
                    source = "full TUN template outbound routing_mark";
                    return true;
                }
            }
            catch
            {
                // Let downstream template parsing handle malformed JSON if needed.
            }
        }

        return false;
    }

    private static bool JsonContainsProperty(JsonNode? node, string propertyName)
    {
        if (node is JsonObject obj)
        {
            return obj.TryGetPropertyValue(propertyName, out var val) && val is not null;
        }
        if (node is JsonArray arr)
        {
            return arr.Any(child => JsonContainsProperty(child, propertyName));
        }
        return false;
    }

    private static bool HasEnabledUdp443BlockRule(RoutingItem? routingItem)
    {
        if (routingItem is null || routingItem.RuleSet.IsNullOrEmpty())
        {
            return false;
        }

        var rules = JsonUtils.Deserialize<List<RulesItem>>(routingItem.RuleSet);
        if (rules is null)
        {
            return false;
        }

        foreach (var r in rules)
        {
            if (!r.Enabled || r.OutboundTag != Global.BlockTag || string.IsNullOrEmpty(r.Port))
            {
                continue;
            }

            var appliesToUdp = string.IsNullOrEmpty(r.Network)
                || r.Network.Split(',', StringSplitOptions.TrimEntries).Any(n => n.Equals("udp", StringComparison.OrdinalIgnoreCase));
            if (!appliesToUdp)
            {
                continue;
            }

            foreach (var tok in r.Port.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (tok == "443")
                {
                    return true;
                }
                if (TryNormalizePortRange(tok, out var s, out var e, out _) && 443 >= s && 443 <= e)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool TryParseNonWildcardCidr(string token, bool allowWildcard, out string normalized)
    {
        normalized = string.Empty;
        try
        {
            if (token.Contains('/'))
            {
                var net = IPNetwork2.Parse(token);
                if (!allowWildcard && net.Cidr == 0)
                {
                    return false;
                }
                normalized = token;
                return true;
            }

            if (IPAddress.TryParse(token, out var ip))
            {
                var bits = ip.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
                normalized = $"{ip}/{bits}";
                return true;
            }
        }
        catch
        {
            // Invalid CIDR
        }

        return false;
    }

    private static bool TryNormalizePortRange(string token, out int startPort, out int endPort, out string normalized)
    {
        startPort = 0;
        endPort = 0;
        normalized = string.Empty;

        var parts = token.Split([':', '-']);
        if (parts.Length != 2
            || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out startPort)
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out endPort)
            || startPort is < 1 or > 65535
            || endPort is < 1 or > 65535
            || startPort > endPort)
        {
            return false;
        }

        normalized = $"{startPort}:{endPort}";
        return true;
    }

    private static void ValidateSingboxMacCapability(Version? versionOverride, NodeValidatorResult validatorResult)
    {
        if (versionOverride is not null)
        {
            if (versionOverride < _minMacFilterVersion)
            {
                validatorResult.Errors.Add(LinuxAutoRedirectTexts.MsgSingboxVersionTooOldForMac(versionOverride.ToString()));
            }
            return;
        }

        var coreInfo = CoreInfoManager.Instance.GetCoreInfo(ECoreType.sing_box);
        var exePath = CoreInfoManager.Instance.GetCoreExecFile(coreInfo, out _);
        if (exePath.IsNullOrEmpty() || !File.Exists(exePath))
        {
            return;
        }

        var detected = TryGetInstalledSingboxVersion(exePath, coreInfo?.VersionArg ?? "version");
        if (detected is null)
        {
            validatorResult.Warnings.Add(LinuxAutoRedirectTexts.MsgSingboxVersionUnknownForMac);
            return;
        }

        if (detected < _minMacFilterVersion)
        {
            validatorResult.Errors.Add(LinuxAutoRedirectTexts.MsgSingboxVersionTooOldForMac(detected.ToString()));
        }
    }

    public static Version? ParseSingboxVersion(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return null;
        }

        var match = SingboxVersionRegex().Match(output);
        if (!match.Success
            || !int.TryParse(match.Groups["maj"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var major)
            || !int.TryParse(match.Groups["min"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var minor))
        {
            return null;
        }

        if (match.Groups["pat"].Success
            && int.TryParse(match.Groups["pat"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var patch))
        {
            return new Version(major, minor, patch);
        }

        return new Version(major, minor);
    }

    private static Version? TryGetInstalledSingboxVersion(string exePath, string versionArg)
    {
        try
        {
            var lastWriteUtc = File.GetLastWriteTimeUtc(exePath);
            if (_versionCache.TryGetValue(exePath, out var cached) && cached.LastWriteUtc == lastWriteUtc)
            {
                return cached.ParsedVersion;
            }

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var output = Utils.GetCliWrapOutput(exePath, versionArg, cts.Token).GetAwaiter().GetResult();
            var parsed = ParseSingboxVersion(output);
            _versionCache[exePath] = (lastWriteUtc, parsed);
            return parsed;
        }
        catch
        {
            return null;
        }
    }
}
