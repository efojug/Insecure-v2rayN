using System.Collections.ObjectModel;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using CliWrap;
using CliWrap.Buffered;

namespace ServiceLib.Models.CoreConfigs;

/// <summary>
///     Immutable validated snapshot of Linux sing-box TUN auto_redirect and kernel-bypass options.
///     Populated only when Linux + sing-box main core + TUN enabled + no independent pre-socks core.
/// </summary>
public sealed record LinuxTunOptions
{
    public string TunInterfaceName { get; init; } = "singbox_tun";
    public bool DualStack { get; init; }
    public IReadOnlyList<string>? TunAddresses { get; init; }
    public IReadOnlyList<string>? IncludeInterface { get; init; }
    public IReadOnlyList<string>? IncludeMacAddress { get; init; }
    public IReadOnlyList<string>? RouteExcludeAddressSet { get; init; }
    public IReadOnlyDictionary<string, Ruleset4Sbox>? VerifiedExcludeRulesets { get; init; }
    public IReadOnlyDictionary<string, string>? VerifiedExcludeRulesetHashes { get; init; }
    public IReadOnlyList<Rule4Sbox>? PreMatchBypassRules { get; init; }
    public string? BridgeNotifySocketPath { get; init; }
    public string? LocalSrssDir { get; init; }
}

public static partial class LinuxTunValidator
{
    public const string DefaultBridgeNotifySocketPath = "/run/v2rayn-bridge/notify.sock";
    public const string BridgeNotifySocketEnvVar = "V2RAYN_LINUX_BRIDGE_NOTIFY_SOCKET";
    public const string DefaultTunInterfaceName = "singbox_tun";

    private const string DisabledRuleCommentPrefix = "# disabled:";
    private static readonly SemanticVersion _minBypassVersion = new(1, 13, 0);
    private static readonly SemanticVersion _minMacAndDnsModeVersion = new(1, 14, 0);

    // Keyed by content SHA-256 + sing-box binary mtime so in-place file replacement can never hit a stale positive cache entry.
    private static readonly ConcurrentDictionary<string, (DateTime ExeWriteUtc, bool IsValid, string Reason)> _srsDecompileCache =
        new(StringComparer.Ordinal);

    // Unified synchronization lock shared by snapshot reuse/creation, in-flight candidate reservations,
    // live LinuxTunOptions registration, and post-commit stale file pruning.
    private static readonly object _snapshotStoreLock = new();
    private static readonly List<WeakReference<LinuxTunOptions>> _liveSnapshots = [];
    private static readonly HashSet<HashSet<string>> _inFlightPinnedPathSets = [];

    [GeneratedRegex(@"sing-box\s+version\s+v?(?<maj>\d+)\.(?<min>\d+)(?:\.(?<pat>\d+))?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SingboxVersionRegex();

    [GeneratedRegex(@"^[0-9a-fA-F]{2}(?:[:\-][0-9a-fA-F]{2}){5}$", RegexOptions.CultureInvariant)]
    private static partial Regex MacAddressRegex();

    public static CoreConfigContext ValidateAndBuildSnapshot(
        CoreConfigContext context,
        NodeValidatorResult validatorResult,
        bool hasIndependentPreCore,
        Version? singboxVersionOverride = null,
        string? localSrssDirOverride = null,
        string? singboxExePathOverride = null)
    {
        // Execute on ThreadPool to guarantee immunity against single-threaded UI SynchronizationContext deadlocks
        // even when external callers invoke this synchronous entry point directly on a UI thread.
        return Task.Run(() => ValidateAndBuildSnapshotAsync(
                context,
                validatorResult,
                hasIndependentPreCore,
                singboxVersionOverride,
                localSrssDirOverride,
                singboxExePathOverride))
            .GetAwaiter()
            .GetResult();
    }

    public static async Task<CoreConfigContext> ValidateAndBuildSnapshotAsync(
        CoreConfigContext context,
        NodeValidatorResult validatorResult,
        bool hasIndependentPreCore,
        Version? singboxVersionOverride = null,
        string? localSrssDirOverride = null,
        string? singboxExePathOverride = null,
        CancellationToken cancellationToken = default)
    {
        // Isolate AppConfig immediately so concurrent/subsequent mutations on live Config cannot desynchronize
        // validated LinuxTunOptions, generated TUN JSON, and LinuxBridgeNotifier payloads.
        var isolatedAppConfig = JsonUtils.DeepCopy(context.AppConfig);
        var isolatedContext = context with { AppConfig = isolatedAppConfig, LinuxTunOptions = null };
        var tun = isolatedAppConfig.TunModeItem;

        if (!isolatedContext.IsLinux || !tun.EnableTun || !tun.AutoRedirect)
        {
            return isolatedContext;
        }

        if (hasIndependentPreCore
            || !isolatedContext.IsTunEnabled
            || isolatedContext.RunCoreType != ECoreType.sing_box
            || isolatedContext.Node.ConfigType == EConfigType.Custom)
        {
            validatorResult.Warnings.Add(LinuxAutoRedirectTexts.MsgAutoRedirectSkippedPreCore);
            return isolatedContext;
        }

        if (TryDetectRoutingMarkConflict(isolatedContext, out var markConflictSource))
        {
            validatorResult.Errors.Add(LinuxAutoRedirectTexts.MsgAutoRedirectRoutingMarkConflict(markConflictSource!));
            return isolatedContext;
        }

        if (isolatedContext.FullConfigTemplate is { Enabled: true } && !isolatedContext.FullConfigTemplate.TunConfig.IsNullOrEmpty())
        {
            // Verify non-empty Full TUN template parses as a JSON object; malformed template must error out early.
            try
            {
                if (JsonNode.Parse(isolatedContext.FullConfigTemplate.TunConfig) is not JsonObject)
                {
                    validatorResult.Errors.Add(ResUI.FailedGenDefaultConfiguration);
                    return isolatedContext;
                }
            }
            catch
            {
                validatorResult.Errors.Add(ResUI.FailedGenDefaultConfiguration);
                return isolatedContext;
            }

            validatorResult.Warnings.Add(LinuxAutoRedirectTexts.MsgAutoRedirectFullTemplateWarning);
            return isolatedContext;
        }

        if (!tun.AutoRoute)
        {
            validatorResult.Errors.Add(LinuxAutoRedirectTexts.MsgAutoRedirectRequiresAutoRoute);
        }

        var tunAddresses = new List<string>(2);
        var rawTunIpv4 = tun.IPv4Address.NullIfEmpty() ?? Global.TunIPv4Address.First();
        if (!TryParseStrictCidr(rawTunIpv4, allowWildcard: false, out var canonicalTunV4, out var tunV4Family)
            || tunV4Family != AddressFamily.InterNetwork)
        {
            validatorResult.Errors.Add($"Invalid TUN IPv4 address CIDR '{rawTunIpv4}' (must be a valid IPv4 prefix).");
        }
        else
        {
            tunAddresses.Add(canonicalTunV4);
        }

        if (tun.EnableIPv6Address)
        {
            var rawTunIpv6 = tun.IPv6Address.NullIfEmpty() ?? Global.TunIPv6Address.First();
            if (!TryParseStrictCidr(rawTunIpv6, allowWildcard: false, out var canonicalTunV6, out var tunV6Family)
                || tunV6Family != AddressFamily.InterNetworkV6)
            {
                validatorResult.Errors.Add($"Invalid TUN IPv6 address CIDR '{rawTunIpv6}' (DualStack=true requires a valid IPv6 prefix).");
            }
            else
            {
                tunAddresses.Add(canonicalTunV6);
            }
        }

        if (!TryNormalizeInterfaces(tun.IncludeInterface, out var includeInterfaces, out var ifError))
        {
            validatorResult.Errors.Add(ifError!);
        }

        var effectiveVersion = ResolveEffectiveSingboxVersion(isolatedContext.CoreVersion, singboxVersionOverride);

        if (!TryNormalizeMacAddresses(tun.IncludeMacAddress, out var includeMacs, out var macError))
        {
            validatorResult.Errors.Add(macError!);
        }
        else if (includeMacs is { Count: > 0 })
        {
            ValidateSingboxMacCapability(effectiveVersion, validatorResult);
        }

        if (!string.IsNullOrEmpty(tun.DnsMode)
            && !string.Equals(tun.DnsMode, Global.TunDnsModeDefault, StringComparison.OrdinalIgnoreCase)
            && !effectiveVersion.Equals(SemanticVersion.Zero)
            && effectiveVersion < _minMacAndDnsModeVersion)
        {
            validatorResult.Errors.Add(LinuxAutoRedirectTexts.MsgSingboxVersionTooOldForDnsMode(effectiveVersion.ToStandardVersionString()));
        }

        var resolveRealSingboxExe = singboxExePathOverride is not null || singboxVersionOverride is null;
        var inFlightReservation = BeginInFlightSnapshotReservation();
        try
        {
            var (setsOk, excludeSets, verifiedExcludeMap, verifiedHashMap, setError) = await ValidateRouteExcludeAddressSetsCoreAsync(
                    tun.RouteExcludeAddressSet,
                    isolatedContext.RoutingItem,
                    localSrssDirOverride,
                    singboxExePathOverride,
                    resolveRealSingboxExe,
                    pinSnapshotCopies: true,
                    inFlightReservation,
                    cancellationToken)
                .ConfigureAwait(false);
            if (!setsOk)
            {
                validatorResult.Errors.Add(setError!);
            }

            var dnsHijackEnabled = !string.Equals(tun.DnsMode, "disabled", StringComparison.OrdinalIgnoreCase);
            if (!TryBuildPreMatchBypassRules(
                    tun.PreMatchBypassRules,
                    dnsHijackEnabled,
                    isolatedContext.RoutingItem,
                    out var bypassRules,
                    validatorResult.Warnings,
                    out var bypassError))
            {
                validatorResult.Errors.Add(bypassError!);
            }
            else if (bypassRules is { Count: > 0 }
                     && !effectiveVersion.Equals(SemanticVersion.Zero)
                     && effectiveVersion < _minBypassVersion)
            {
                validatorResult.Errors.Add(LinuxAutoRedirectTexts.MsgSingboxVersionTooOldForBypass(effectiveVersion.ToStandardVersionString()));
            }

            if (!TryNormalizeBridgeSocketPath(tun.BridgeNotifySocketPath, out var socketPath, out var socketError))
            {
                validatorResult.Errors.Add(socketError!);
            }

            if (!validatorResult.Success)
            {
                return isolatedContext;
            }

            IReadOnlyDictionary<string, Ruleset4Sbox>? immutableExcludeMap = null;
            if (verifiedExcludeMap is { Count: > 0 })
            {
                var clonedDict = new Dictionary<string, Ruleset4Sbox>(verifiedExcludeMap.Count, StringComparer.Ordinal);
                foreach (var (k, v) in verifiedExcludeMap)
                {
                    clonedDict[k] = JsonUtils.DeepCopy(v);
                }
                immutableExcludeMap = new ReadOnlyDictionary<string, Ruleset4Sbox>(clonedDict);
            }

            IReadOnlyDictionary<string, string>? immutableHashMap = verifiedHashMap is { Count: > 0 }
                ? new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(verifiedHashMap, StringComparer.Ordinal))
                : null;

            IReadOnlyList<Rule4Sbox>? immutableBypassRules = bypassRules is { Count: > 0 }
                ? Array.AsReadOnly(bypassRules.Select(r => JsonUtils.DeepCopy(r)).ToArray())
                : null;

            var snapshot = new LinuxTunOptions
            {
                TunInterfaceName = DefaultTunInterfaceName,
                DualStack = tun.EnableIPv6Address,
                TunAddresses = Array.AsReadOnly(tunAddresses.ToArray()),
                IncludeInterface = includeInterfaces is { Count: > 0 } ? Array.AsReadOnly(includeInterfaces.ToArray()) : null,
                IncludeMacAddress = includeMacs is { Count: > 0 } ? Array.AsReadOnly(includeMacs.ToArray()) : null,
                RouteExcludeAddressSet = excludeSets is { Count: > 0 } ? Array.AsReadOnly(excludeSets.ToArray()) : null,
                VerifiedExcludeRulesets = immutableExcludeMap,
                VerifiedExcludeRulesetHashes = immutableHashMap,
                PreMatchBypassRules = immutableBypassRules,
                BridgeNotifySocketPath = socketPath,
                LocalSrssDir = localSrssDirOverride,
            };

            // Atomically register live snapshot and release temporary in-flight reservation under _snapshotStoreLock.
            CommitLiveSnapshotAndReleaseReservation(snapshot, inFlightReservation);
            inFlightReservation = null;

            return isolatedContext with
            {
                LinuxTunOptions = snapshot,
            };
        }
        finally
        {
            ReleaseInFlightSnapshotReservation(inFlightReservation);
        }
    }

    public static bool VerifyFinalLinuxTunCandidateJson(string? jsonContent, LinuxTunOptions expected, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(jsonContent))
        {
            error = "generated configuration JSON is empty";
            return false;
        }

        JsonObject? root;
        try
        {
            root = JsonNode.Parse(jsonContent) as JsonObject;
        }
        catch (Exception ex)
        {
            error = $"generated configuration is not valid JSON: {ex.Message}";
            return false;
        }

        if (root is null)
        {
            error = "generated configuration root is not a JSON object";
            return false;
        }

        var inbounds = root["inbounds"] as JsonArray;
        var tunNodes = inbounds?
            .OfType<JsonObject>()
            .Where(i => string.Equals(i["type"]?.GetValue<string>(), "tun", StringComparison.OrdinalIgnoreCase))
            .ToList() ?? [];

        if (tunNodes.Count != 1)
        {
            error = $"expected exactly 1 TUN inbound, found {tunNodes.Count}";
            return false;
        }

        var tunObj = tunNodes[0];
        var ifName = tunObj["interface_name"]?.GetValue<string>();
        if (!string.Equals(ifName, expected.TunInterfaceName, StringComparison.Ordinal))
        {
            error = $"TUN interface_name mismatch (expected '{expected.TunInterfaceName}', got '{ifName}')";
            return false;
        }

        if (tunObj["auto_route"]?.GetValue<bool>() != true || tunObj["auto_redirect"]?.GetValue<bool>() != true)
        {
            error = "TUN inbound requires both auto_route=true and auto_redirect=true";
            return false;
        }

        // Strictly verify TUN address count AND actual IPv4 / IPv6 address families against DualStack snapshot.
        if (tunObj["address"] is not JsonArray addrArr || addrArr.Count == 0)
        {
            error = "TUN inbound is missing 'address' array";
            return false;
        }

        var expectedAddrCount = expected.DualStack ? 2 : 1;
        if (addrArr.Count != expectedAddrCount)
        {
            error = $"TUN address count mismatch (expected {expectedAddrCount}, got {addrArr.Count})";
            return false;
        }

        var ipv4Count = 0;
        var ipv6Count = 0;
        var parsedTunAddrs = new List<string>(addrArr.Count);
        foreach (var addrNode in addrArr)
        {
            if (addrNode is not JsonValue av || !av.TryGetValue<string>(out var rawAddr)
                || !TryParseStrictCidr(rawAddr, allowWildcard: false, out var canonicalAddr, out var fam))
            {
                error = $"TUN inbound contains invalid address CIDR '{addrNode}'";
                return false;
            }
            parsedTunAddrs.Add(canonicalAddr);
            if (fam == AddressFamily.InterNetwork)
            {
                ipv4Count++;
            }
            else if (fam == AddressFamily.InterNetworkV6)
            {
                ipv6Count++;
            }
        }

        var expectedV6Count = expected.DualStack ? 1 : 0;
        if (ipv4Count != 1 || ipv6Count != expectedV6Count)
        {
            error = $"TUN address family mismatch for DualStack={expected.DualStack} (expected 1 IPv4 + {expectedV6Count} IPv6, got {ipv4Count} IPv4 + {ipv6Count} IPv6)";
            return false;
        }

        if (expected.TunAddresses is { Count: > 0 }
            && !parsedTunAddrs.SequenceEqual(expected.TunAddresses, StringComparer.Ordinal))
        {
            error = "TUN inbound addresses drifted from validated snapshot";
            return false;
        }

        // Verify include_interface, include_mac_address, and route_exclude_address_set match snapshot verbatim.
        if (!TryExtractOptionalStringArray(tunObj["include_interface"], "include_interface", out var actualInterfaces, out error)
            || !actualInterfaces.SequenceEqual(expected.IncludeInterface ?? [], StringComparer.Ordinal))
        {
            error ??= "TUN include_interface does not match validated snapshot";
            return false;
        }

        if (!TryExtractOptionalStringArray(tunObj["include_mac_address"], "include_mac_address", out var actualMacs, out error)
            || !actualMacs.SequenceEqual(expected.IncludeMacAddress ?? [], StringComparer.Ordinal))
        {
            error ??= "TUN include_mac_address does not match validated snapshot";
            return false;
        }

        if (!TryExtractOptionalStringArray(tunObj["route_exclude_address_set"], "route_exclude_address_set", out var actualExcludeSets, out error)
            || !actualExcludeSets.SequenceEqual(expected.RouteExcludeAddressSet ?? [], StringComparer.Ordinal))
        {
            error ??= "TUN route_exclude_address_set does not match validated snapshot";
            return false;
        }

        if (expected.RouteExcludeAddressSet is { Count: > 0 })
        {
            var routeObj = root["route"] as JsonObject;
            var ruleSetArr = routeObj?["rule_set"] as JsonArray ?? [];
            var ruleSetsByTag = ruleSetArr
                .OfType<JsonObject>()
                .Where(o => !string.IsNullOrEmpty(o["tag"]?.GetValue<string>()))
                .ToDictionary(o => o["tag"]!.GetValue<string>(), o => o, StringComparer.Ordinal);

            foreach (var tag in expected.RouteExcludeAddressSet)
            {
                if (!ruleSetsByTag.TryGetValue(tag, out var rsObj))
                {
                    error = $"missing route.rule_set definition for static exclude tag '{tag}'";
                    return false;
                }

                var rsType = rsObj["type"]?.GetValue<string>();
                if (string.Equals(rsType, "remote", StringComparison.OrdinalIgnoreCase))
                {
                    error = $"static TUN exclude tag '{tag}' unexpectedly degraded to remote rule-set";
                    return false;
                }

                if (expected.VerifiedExcludeRulesets is not null
                    && expected.VerifiedExcludeRulesets.TryGetValue(tag, out var expectedSet)
                    && !string.Equals(rsType, expectedSet.type, StringComparison.OrdinalIgnoreCase))
                {
                    error = $"static TUN exclude tag '{tag}' rule_set type '{rsType}' drifted from snapshot type '{expectedSet.type}'";
                    return false;
                }

                if (string.Equals(rsType, "local", StringComparison.OrdinalIgnoreCase))
                {
                    var rsPath = rsObj["path"]?.GetValue<string>();
                    if (string.IsNullOrWhiteSpace(rsPath) || !Path.IsPathRooted(rsPath) || !File.Exists(rsPath))
                    {
                        error = $"static TUN exclude local file for '{tag}' is not an existing rooted path: '{rsPath}'";
                        return false;
                    }

                    if (expected.VerifiedExcludeRulesets is not null
                        && expected.VerifiedExcludeRulesets.TryGetValue(tag, out var expectedLocalSet)
                        && !string.Equals(rsPath, expectedLocalSet.path, StringComparison.Ordinal))
                    {
                        error = $"static TUN exclude local path for '{tag}' drifted from pinned snapshot path";
                        return false;
                    }

                    if (expected.VerifiedExcludeRulesetHashes is not null
                        && expected.VerifiedExcludeRulesetHashes.TryGetValue(tag, out var expectedSha256))
                    {
                        var actualSha256 = ComputeFileSha256Hex(rsPath);
                        if (!string.Equals(actualSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
                        {
                            error = $"static TUN exclude pinned file for '{tag}' failed SHA-256 integrity verification";
                            return false;
                        }
                    }
                }
                else if (string.Equals(rsType, "inline", StringComparison.OrdinalIgnoreCase))
                {
                    if (!ValidatePureIpRulesJsonArray(rsObj["rules"], out _, out var inlineErr))
                    {
                        error = $"static TUN exclude inline rule-set '{tag}' failed pure-IP check: {inlineErr}";
                        return false;
                    }
                }
                else
                {
                    error = $"unsupported static TUN exclude rule_set type '{rsType}' for tag '{tag}'";
                    return false;
                }
            }
        }

        return true;
    }

    private static bool TryExtractOptionalStringArray(JsonNode? node, string fieldName, out List<string> values, out string? error)
    {
        values = [];
        error = null;
        if (node is null)
        {
            return true;
        }

        if (node is not JsonArray arr)
        {
            error = $"TUN field '{fieldName}' must be a JSON string array";
            return false;
        }

        foreach (var elem in arr)
        {
            if (elem is not JsonValue jv || !jv.TryGetValue<string>(out var s) || string.IsNullOrEmpty(s))
            {
                error = $"TUN field '{fieldName}' contains an invalid or empty element";
                return false;
            }
            values.Add(s);
        }

        return true;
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
        out string? error,
        string? singboxExePathOverride = null)
    {
        var (ok, tags, _, _, err) = Task.Run(() => ValidateRouteExcludeAddressSetsCoreAsync(
                rawTags,
                routingItem,
                localSrssDirOverride,
                singboxExePathOverride,
                resolveRealSingboxExe: true,
                pinSnapshotCopies: false,
                inFlightReservation: null,
                CancellationToken.None))
            .GetAwaiter()
            .GetResult();
        normalizedTags = tags;
        error = err;
        return ok;
    }

    public static async Task<(bool Success, List<string>? NormalizedTags, string? Error)> TryValidateRouteExcludeAddressSetsAsync(
        IEnumerable<string>? rawTags,
        RoutingItem? routingItem,
        string? localSrssDirOverride = null,
        string? singboxExePathOverride = null,
        CancellationToken cancellationToken = default)
    {
        var (ok, tags, _, _, err) = await ValidateRouteExcludeAddressSetsCoreAsync(
                rawTags,
                routingItem,
                localSrssDirOverride,
                singboxExePathOverride,
                resolveRealSingboxExe: true,
                pinSnapshotCopies: false,
                inFlightReservation: null,
                cancellationToken)
            .ConfigureAwait(false);
        return (ok, tags, err);
    }

    private static async Task<(bool Success, List<string>? NormalizedTags, Dictionary<string, Ruleset4Sbox>? VerifiedMap, Dictionary<string, string>? VerifiedHashes, string? Error)> ValidateRouteExcludeAddressSetsCoreAsync(
        IEnumerable<string>? rawTags,
        RoutingItem? routingItem,
        string? localSrssDirOverride,
        string? singboxExePathOverride,
        bool resolveRealSingboxExe,
        bool pinSnapshotCopies,
        HashSet<string>? inFlightReservation,
        CancellationToken cancellationToken)
    {
        if (rawTags is null)
        {
            return (true, null, null, null, null);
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
            return (true, null, null, null, null);
        }

        if (!TryLoadRawCustomRulesetNodes(routingItem, out var customNodesByTag, out var loadErr))
        {
            return (false, null, null, null, LinuxAutoRedirectTexts.MsgInvalidRouteExcludeAddressSet("*", loadErr!));
        }

        var localSrssDir = localSrssDirOverride ?? Utils.GetBinPath("srss");
        var snapshotStoreDir = localSrssDirOverride is not null
            ? Path.Combine(localSrssDirOverride, ".verified-rulesets")
            : Utils.GetBinConfigPath("verified-rulesets");
        var singboxExe = ResolveSingboxExePath(singboxExePathOverride, resolveRealSingboxExe);
        var verifiedMap = new Dictionary<string, Ruleset4Sbox>(tokens.Count, StringComparer.Ordinal);
        var verifiedHashes = new Dictionary<string, string>(tokens.Count, StringComparer.Ordinal);

        foreach (var tag in tokens)
        {
            if (tag.Contains('/') || tag.Contains('\\') || tag.Contains(':')
                || tag.EndsWith(".srs", StringComparison.OrdinalIgnoreCase)
                || tag.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                return (false, null, null, null, LinuxAutoRedirectTexts.MsgInvalidRouteExcludeAddressSet(
                    tag,
                    "expected a rule-set tag, not a file path, CIDR, or prefix expression"));
            }

            if (IPAddress.TryParse(tag, out _) || tag.StartsWith("geosite", StringComparison.OrdinalIgnoreCase))
            {
                return (false, null, null, null, LinuxAutoRedirectTexts.MsgInvalidRouteExcludeAddressSet(
                    tag,
                    "GeoSite or raw IP/domain cannot be used in route_exclude_address_set"));
            }

            if (customNodesByTag.TryGetValue(tag, out var customObj))
            {
                var (customOk, resolvedSet, contentHash, customReason) = await ValidateAndResolveCustomIpRulesetAsync(
                        tag,
                        customObj,
                        snapshotStoreDir,
                        pinSnapshotCopies,
                        inFlightReservation,
                        singboxExe,
                        cancellationToken)
                    .ConfigureAwait(false);
                if (!customOk || resolvedSet is null)
                {
                    return (false, null, null, null, LinuxAutoRedirectTexts.MsgInvalidRouteExcludeAddressSet(tag, customReason));
                }

                verifiedMap[tag] = resolvedSet;
                if (!string.IsNullOrEmpty(contentHash))
                {
                    verifiedHashes[tag] = contentHash;
                }
                continue;
            }

            if (!SrsFileHelper.TryGetManagedSrsPath(localSrssDir, tag, out var srsPath) || !File.Exists(srsPath))
            {
                return (false, null, null, null, LinuxAutoRedirectTexts.MsgInvalidRouteExcludeAddressSet(
                    tag,
                    "tag is neither defined in custom rule-sets nor present as a verified local .srs file"));
            }

            var canonicalSrsPath = Path.GetFullPath(srsPath);
            var (srsOk, pinnedPath, srsHash, srsReason) = await StageAndValidateLocalRulesetFileAsync(
                    tag,
                    canonicalSrsPath,
                    format: "binary",
                    snapshotStoreDir,
                    pinSnapshotCopies,
                    inFlightReservation,
                    singboxExe,
                    cancellationToken)
                .ConfigureAwait(false);
            if (!srsOk || string.IsNullOrEmpty(pinnedPath))
            {
                return (false, null, null, null, LinuxAutoRedirectTexts.MsgInvalidRouteExcludeAddressSet(tag, srsReason));
            }

            verifiedMap[tag] = new Ruleset4Sbox
            {
                tag = tag,
                type = "local",
                format = "binary",
                path = pinnedPath,
            };
            verifiedHashes[tag] = srsHash;
        }

        // NOTE: Never prune old snapshot files during candidate build/validation; pruning only runs
        // post-commit in CoreManager after a new instance is verified healthy, preserving active,
        // rollback, and uncommitted candidate snapshots regardless of age.
        return (true, tokens, verifiedMap, verifiedHashes, null);
    }

    private static bool TryLoadRawCustomRulesetNodes(
        RoutingItem? routingItem,
        out Dictionary<string, JsonObject> nodesByTag,
        out string? error)
    {
        nodesByTag = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        error = null;
        if (routingItem is null || routingItem.CustomRulesetPath4Singbox.IsNullOrEmpty())
        {
            return true;
        }

        var rawPath = routingItem.CustomRulesetPath4Singbox;
        string? content = null;
        if (File.Exists(rawPath))
        {
            content = File.ReadAllText(rawPath);
        }
        else
        {
            var cfgPath = Utils.GetConfigPath(rawPath);
            content = File.Exists(cfgPath)
                ? File.ReadAllText(cfgPath)
                : EmbedUtils.LoadResource(rawPath);
        }

        if (content.IsNullOrEmpty())
        {
            return true;
        }

        JsonArray? arr;
        try
        {
            arr = JsonNode.Parse(content) as JsonArray;
        }
        catch (Exception ex)
        {
            error = $"custom rule-set JSON is malformed: {ex.Message}";
            return false;
        }

        if (arr is null)
        {
            error = "custom rule-set JSON root must be an array";
            return false;
        }

        foreach (var item in arr)
        {
            if (item is not JsonObject obj)
            {
                continue;
            }
            var tag = obj["tag"]?.GetValue<string>()?.Trim();
            if (string.IsNullOrEmpty(tag))
            {
                continue;
            }
            if (!nodesByTag.TryAdd(tag, obj))
            {
                error = $"duplicate rule-set tag '{tag}' in custom rule-set file";
                return false;
            }
        }

        return true;
    }

    private static async Task<(bool Success, Ruleset4Sbox? Resolved, string? ContentSha256, string Reason)> ValidateAndResolveCustomIpRulesetAsync(
        string tag,
        JsonObject rawRuleset,
        string snapshotStoreDir,
        bool pinSnapshotCopy,
        HashSet<string>? inFlightReservation,
        string? singboxExe,
        CancellationToken cancellationToken)
    {
        var type = rawRuleset["type"]?.GetValue<string>()?.Trim();
        if (string.Equals(type, "inline", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var (propName, propVal) in rawRuleset)
            {
                if (propVal is null)
                {
                    continue;
                }
                if (propName is not ("tag" or "type" or "rules"))
                {
                    return (false, null, null, $"inline rule-set contains unsupported property '{propName}'");
                }
            }

            if (!ValidatePureIpRulesJsonArray(rawRuleset["rules"], out var normalizedRules, out var reason))
            {
                return (false, null, null, reason);
            }

            return (true, new Ruleset4Sbox
            {
                tag = tag,
                type = "inline",
                rules = normalizedRules,
            }, null, string.Empty);
        }

        if (string.Equals(type, "local", StringComparison.OrdinalIgnoreCase))
        {
            var format = rawRuleset["format"]?.GetValue<string>()?.Trim().ToLowerInvariant();
            var rawPath = rawRuleset["path"]?.GetValue<string>()?.Trim();
            if (string.IsNullOrEmpty(format) || string.IsNullOrEmpty(rawPath))
            {
                return (false, null, null, "local rule-set is missing format or path");
            }

            if (format is not ("source" or "binary"))
            {
                return (false, null, null, $"unsupported local rule-set format '{format}' (expected 'source' or 'binary')");
            }

            string? resolvedPath = null;
            if (Path.IsPathRooted(rawPath))
            {
                var full = Path.GetFullPath(rawPath);
                if (File.Exists(full))
                {
                    resolvedPath = full;
                }
            }
            else
            {
                var inConfigDir = Path.GetFullPath(Utils.GetConfigPath(rawPath));
                if (File.Exists(inConfigDir))
                {
                    resolvedPath = inConfigDir;
                }
                else
                {
                    var inBinConfigDir = Path.GetFullPath(Utils.GetBinConfigPath(rawPath));
                    if (File.Exists(inBinConfigDir))
                    {
                        resolvedPath = inBinConfigDir;
                    }
                    else
                    {
                        var inCwd = Path.GetFullPath(rawPath);
                        if (File.Exists(inCwd))
                        {
                            resolvedPath = inCwd;
                        }
                    }
                }
            }

            if (string.IsNullOrEmpty(resolvedPath))
            {
                return (false, null, null, $"local rule-set file not found: '{rawPath}'");
            }

            var (ok, pinnedOrResolvedPath, sha256, fileReason) = await StageAndValidateLocalRulesetFileAsync(
                    tag,
                    resolvedPath,
                    format,
                    snapshotStoreDir,
                    pinSnapshotCopy,
                    inFlightReservation,
                    singboxExe,
                    cancellationToken)
                .ConfigureAwait(false);
            if (!ok || string.IsNullOrEmpty(pinnedOrResolvedPath))
            {
                return (false, null, null, fileReason);
            }

            return (true, new Ruleset4Sbox
            {
                tag = tag,
                type = "local",
                format = format,
                path = pinnedOrResolvedPath,
            }, sha256, string.Empty);
        }

        return (false, null, null, $"rule-set type '{type}' is not supported for static TUN kernel exclusion (use verified local or inline pure-IP rule-sets)");
    }

    public static string ComputeFileSha256Hex(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            return Convert.ToHexStringLower(SHA256.HashData(fs));
        }
        catch
        {
            return string.Empty;
        }
    }

    private static async Task<(bool IsValid, string? EffectivePath, string Sha256, string Reason)> StageAndValidateLocalRulesetFileAsync(
        string tag,
        string sourcePath,
        string format,
        string snapshotStoreDir,
        bool pinSnapshotCopy,
        HashSet<string>? inFlightReservation,
        string? singboxExe,
        CancellationToken cancellationToken)
    {
        byte[] rawBytes;
        try
        {
            rawBytes = await File.ReadAllBytesAsync(sourcePath, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return (false, null, string.Empty, $"failed to read local rule-set '{sourcePath}': {ex.Message}");
        }

        var sha256 = Convert.ToHexStringLower(SHA256.HashData(rawBytes));
        var ext = format == "source" ? ".json" : ".srs";
        var targetDir = pinSnapshotCopy ? snapshotStoreDir : Path.GetTempPath();
        Directory.CreateDirectory(targetDir);

        var tempCandidatePath = Path.Combine(targetDir, $".stage-{SanitizeTagForFileName(tag)}-{Guid.NewGuid():N}{ext}");
        try
        {
            await File.WriteAllBytesAsync(tempCandidatePath, rawBytes, cancellationToken).ConfigureAwait(false);
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(tempCandidatePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch
                {
                }
            }

            bool isValid;
            string reason;
            if (format == "source")
            {
                isValid = ValidatePureIpSourceRulesetFile(tempCandidatePath, out reason);
            }
            else
            {
                (isValid, reason) = await ValidateBinarySrsFileAsync(tempCandidatePath, sha256, singboxExe, cancellationToken)
                    .ConfigureAwait(false);
            }

            if (!isValid)
            {
                return (false, null, string.Empty, reason);
            }

            if (!pinSnapshotCopy)
            {
                return (true, sourcePath, sha256, string.Empty);
            }

            var pinnedPath = Path.GetFullPath(Path.Combine(snapshotStoreDir, $"{SanitizeTagForFileName(tag)}-{sha256[..16]}{ext}"));
            lock (_snapshotStoreLock)
            {
                inFlightReservation?.Add(pinnedPath);
                if (!File.Exists(pinnedPath) || !string.Equals(ComputeFileSha256Hex(pinnedPath), sha256, StringComparison.OrdinalIgnoreCase))
                {
                    File.Move(tempCandidatePath, pinnedPath, overwrite: true);
                }
            }

            return (true, pinnedPath, sha256, string.Empty);
        }
        finally
        {
            try
            {
                if (File.Exists(tempCandidatePath))
                {
                    File.Delete(tempCandidatePath);
                }
            }
            catch
            {
            }
        }
    }

    private static string SanitizeTagForFileName(string tag)
    {
        var sb = new StringBuilder(tag.Length);
        foreach (var ch in tag)
        {
            sb.Append(char.IsLetterOrDigit(ch) || ch is '-' or '_' ? ch : '_');
        }
        return sb.Length > 0 ? sb.ToString() : "ruleset";
    }

    private static HashSet<string> BeginInFlightSnapshotReservation()
    {
        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var set = new HashSet<string>(comparer);
        lock (_snapshotStoreLock)
        {
            _inFlightPinnedPathSets.Add(set);
        }
        return set;
    }

    private static void CommitLiveSnapshotAndReleaseReservation(LinuxTunOptions snapshot, HashSet<string>? reservation)
    {
        lock (_snapshotStoreLock)
        {
            if (snapshot.VerifiedExcludeRulesets is { Count: > 0 })
            {
                _liveSnapshots.RemoveAll(wr => !wr.TryGetTarget(out _));
                _liveSnapshots.Add(new WeakReference<LinuxTunOptions>(snapshot));
            }
            if (reservation is not null)
            {
                _inFlightPinnedPathSets.Remove(reservation);
            }
        }
    }

    private static void ReleaseInFlightSnapshotReservation(HashSet<string>? reservation)
    {
        if (reservation is null)
        {
            return;
        }
        lock (_snapshotStoreLock)
        {
            _inFlightPinnedPathSets.Remove(reservation);
        }
    }

    /// <summary>
    ///     Prunes unreferenced versioned rule-set snapshot files older than <paramref name="maxUnreferencedAge" /> (default 24h).
    ///     Must be invoked ONLY after a successful core switchover commit — never during candidate build/validation —
    ///     and executes atomically under <see cref="_snapshotStoreLock" /> so concurrent snapshot reuse/registration
    ///     can never race with file deletion.
    /// </summary>
    public static void PruneStaleRuleSetSnapshotsAfterCommit(
        string? snapshotStoreDir,
        IEnumerable<CoreConfigContext?>? protectedContexts,
        IEnumerable<string?>? protectedConfigJsonPaths = null,
        TimeSpan? maxUnreferencedAge = null)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(snapshotStoreDir) || !Directory.Exists(snapshotStoreDir))
            {
                return;
            }

            var pathComparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
            var diskConfigPaths = new List<string>();

            foreach (var cfgJsonPath in protectedConfigJsonPaths ?? [])
            {
                if (string.IsNullOrWhiteSpace(cfgJsonPath) || !File.Exists(cfgJsonPath))
                {
                    continue;
                }

                try
                {
                    var root = JsonNode.Parse(File.ReadAllText(cfgJsonPath)) as JsonObject;
                    var ruleSetArr = (root?["route"] as JsonObject)?["rule_set"] as JsonArray;
                    foreach (var rsObj in ruleSetArr?.OfType<JsonObject>() ?? [])
                    {
                        var rsPath = rsObj["path"]?.GetValue<string>();
                        if (!string.IsNullOrWhiteSpace(rsPath) && Path.IsPathRooted(rsPath))
                        {
                            diskConfigPaths.Add(Path.GetFullPath(rsPath));
                        }
                    }
                }
                catch
                {
                }
            }

            static void CollectSnapshotPathsFromOptions(LinuxTunOptions? opts, HashSet<string> target)
            {
                if (opts?.VerifiedExcludeRulesets is not { Count: > 0 } map)
                {
                    return;
                }

                foreach (var rs in map.Values)
                {
                    if (!string.IsNullOrWhiteSpace(rs.path))
                    {
                        try { target.Add(Path.GetFullPath(rs.path)); } catch { }
                    }
                }
            }

            lock (_snapshotStoreLock)
            {
                if (!Directory.Exists(snapshotStoreDir))
                {
                    return;
                }

                var keepSet = new HashSet<string>(diskConfigPaths, pathComparer);

                foreach (var ctx in protectedContexts ?? [])
                {
                    CollectSnapshotPathsFromOptions(ctx?.LinuxTunOptions, keepSet);
                }

                foreach (var inFlightSet in _inFlightPinnedPathSets)
                {
                    foreach (var reservedPath in inFlightSet)
                    {
                        keepSet.Add(reservedPath);
                    }
                }

                for (var i = _liveSnapshots.Count - 1; i >= 0; i--)
                {
                    if (_liveSnapshots[i].TryGetTarget(out var liveOpts))
                    {
                        CollectSnapshotPathsFromOptions(liveOpts, keepSet);
                    }
                    else
                    {
                        _liveSnapshots.RemoveAt(i);
                    }
                }

                var nowUtc = DateTime.UtcNow;
                var cutoffUtc = nowUtc - (maxUnreferencedAge ?? TimeSpan.FromHours(24));
                var stageTempCutoffUtc = nowUtc - TimeSpan.FromMinutes(15);

                foreach (var file in Directory.GetFiles(snapshotStoreDir))
                {
                    var fileName = Path.GetFileName(file);
                    var full = Path.GetFullPath(file);
                    if (keepSet.Contains(full))
                    {
                        continue;
                    }

                    var mtimeUtc = File.GetLastWriteTimeUtc(full);
                    if (fileName.StartsWith(".stage-", StringComparison.Ordinal))
                    {
                        if (mtimeUtc < stageTempCutoffUtc)
                        {
                            try { File.Delete(full); } catch { }
                        }
                        continue;
                    }

                    if (mtimeUtc < cutoffUtc)
                    {
                        try { File.Delete(full); } catch { }
                    }
                }
            }
        }
        catch
        {
        }
    }

    public static bool ValidatePureIpSourceRulesetFile(string fullPath, out string reason)
    {
        reason = string.Empty;
        try
        {
            var json = File.ReadAllText(fullPath);
            if (JsonNode.Parse(json) is not JsonObject rootObj)
            {
                reason = "source rule-set JSON root must be an object";
                return false;
            }

            return ValidatePureIpRulesJsonArray(rootObj["rules"], out _, out reason);
        }
        catch (Exception ex)
        {
            reason = $"failed to parse source rule-set JSON: {ex.Message}";
            return false;
        }
    }

    /// <summary>
    ///     Enforces a strict whitelist on rule-set rules used for <c>route_exclude_address_set</c>:
    ///     every rule must contain ONLY valid non-wildcard destination <c>ip_cidr</c> (string or string array)
    ///     and optional <c>"type": "default"</c>. Ports, sources, domains, <c>invert</c>, nested logical rules,
    ///     and unknown fields are rejected because sing-box ignores them when building static firewall IP sets.
    /// </summary>
    public static bool ValidatePureIpRulesJsonArray(JsonNode? rulesNode, out List<Rule4Sbox> normalizedRules, out string reason)
    {
        normalizedRules = [];
        reason = string.Empty;

        if (rulesNode is not JsonArray rulesArr || rulesArr.Count == 0)
        {
            reason = "rule-set has no rules";
            return false;
        }

        var ruleIdx = 0;
        foreach (var entry in rulesArr)
        {
            ruleIdx++;
            if (entry is not JsonObject ruleObj)
            {
                reason = $"rule #{ruleIdx} is not a JSON object";
                return false;
            }

            var cidrs = new List<string>();
            foreach (var (propName, propVal) in ruleObj)
            {
                if (propVal is null)
                {
                    continue;
                }

                if (string.Equals(propName, "type", StringComparison.Ordinal))
                {
                    var ruleType = (propVal as JsonValue)?.TryGetValue<string>(out var s) == true ? s : null;
                    if (!string.Equals(ruleType, "default", StringComparison.Ordinal))
                    {
                        reason = $"rule #{ruleIdx} uses unsupported rule type '{ruleType}' (logical rules cannot be used in route_exclude_address_set)";
                        return false;
                    }
                    continue;
                }

                if (string.Equals(propName, "ip_cidr", StringComparison.Ordinal))
                {
                    if (propVal is JsonValue singleVal && singleVal.TryGetValue<string>(out var singleCidr))
                    {
                        var trimmed = singleCidr?.Trim() ?? string.Empty;
                        if (!TryParseStrictCidr(trimmed, allowWildcard: false, out var canonical, out _))
                        {
                            reason = $"rule #{ruleIdx} contains invalid or wildcard ip_cidr '{singleCidr}'";
                            return false;
                        }
                        cidrs.Add(canonical);
                    }
                    else if (propVal is JsonArray cidrArr)
                    {
                        foreach (var cidrNode in cidrArr)
                        {
                            if (cidrNode is not JsonValue cv || !cv.TryGetValue<string>(out var rawCidr))
                            {
                                reason = $"rule #{ruleIdx} contains non-string ip_cidr element";
                                return false;
                            }
                            var trimmed = rawCidr?.Trim() ?? string.Empty;
                            if (!TryParseStrictCidr(trimmed, allowWildcard: false, out var canonical, out _))
                            {
                                reason = $"rule #{ruleIdx} contains invalid or wildcard ip_cidr '{rawCidr}'";
                                return false;
                            }
                            cidrs.Add(canonical);
                        }
                    }
                    else
                    {
                        reason = $"rule #{ruleIdx} has malformed ip_cidr field";
                        return false;
                    }
                    continue;
                }

                // Reject port, port_range, source_ip_cidr, domain*, invert, network, protocol, rules, and any unknown condition.
                reason = $"rule #{ruleIdx} contains '{propName}', which sing-box ignores when extracting static IP sets for route_exclude_address_set (only pure destination ip_cidr rules are allowed; use Pre-Match Bypass or L2 bridge rules instead)";
                return false;
            }

            if (cidrs.Count == 0)
            {
                reason = $"rule #{ruleIdx} does not contain any destination ip_cidr entries";
                return false;
            }

            normalizedRules.Add(new Rule4Sbox { ip_cidr = cidrs });
        }

        return true;
    }

    public static bool VerifySrsBinaryHeaderAndZlib(string fullPath, out string reason)
    {
        reason = string.Empty;
        try
        {
            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (fs.Length < 8)
            {
                reason = "corrupted .srs file (too small)";
                return false;
            }

            Span<byte> header = stackalloc byte[4];
            if (fs.Read(header) != 4
                || header[0] != (byte)'S'
                || header[1] != (byte)'R'
                || header[2] != (byte)'S')
            {
                reason = "corrupted .srs file (invalid SRS magic header)";
                return false;
            }

            if (header[3] is < 1 or > 8)
            {
                reason = $"unsupported .srs binary version '{header[3]}'";
                return false;
            }

            using var zlib = new ZLibStream(fs, CompressionMode.Decompress);
            var buffer = new byte[8192];
            long totalRead = 0;
            const long maxDecompressedBytes = 64L * 1024 * 1024;
            int read;
            while ((read = zlib.Read(buffer, 0, buffer.Length)) > 0)
            {
                totalRead += read;
                if (totalRead > maxDecompressedBytes)
                {
                    reason = ".srs decompressed payload exceeds safety limit";
                    return false;
                }
            }

            if (totalRead < 2)
            {
                reason = "corrupted .srs file (empty compressed rule payload)";
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            reason = $"corrupted .srs binary stream: {ex.Message}";
            return false;
        }
    }

    private static async Task<(bool IsValid, string Reason)> ValidateBinarySrsFileAsync(
        string stagedPath,
        string contentSha256,
        string? singboxExe,
        CancellationToken cancellationToken)
    {
        if (!VerifySrsBinaryHeaderAndZlib(stagedPath, out var headerReason))
        {
            return (false, headerReason);
        }

        if (string.IsNullOrEmpty(singboxExe) || !File.Exists(singboxExe))
        {
            return (true, string.Empty);
        }

        var exeMtime = File.GetLastWriteTimeUtc(singboxExe);
        if (_srsDecompileCache.TryGetValue(contentSha256, out var cached)
            && cached.ExeWriteUtc == exeMtime)
        {
            return (cached.IsValid, cached.Reason);
        }

        var tempJson = Path.Combine(Path.GetTempPath(), $"v2rayn-srs-check-{Guid.NewGuid():N}.json");
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(5));

            var decompileResult = await Cli.Wrap(singboxExe)
                .WithArguments(["rule-set", "decompile", "-o", tempJson, stagedPath])
                .WithValidation(CommandResultValidation.None)
                .ExecuteBufferedAsync(cts.Token)
                .ConfigureAwait(false);

            if (decompileResult.ExitCode != 0 || !File.Exists(tempJson))
            {
                var errText = string.IsNullOrWhiteSpace(decompileResult.StandardError)
                    ? decompileResult.StandardOutput
                    : decompileResult.StandardError;
                var failReason = $"sing-box rule-set decompile failed: {errText?.Trim()}";
                _srsDecompileCache[contentSha256] = (exeMtime, false, failReason);
                return (false, failReason);
            }

            var isValid = ValidatePureIpSourceRulesetFile(tempJson, out var ruleReason);
            _srsDecompileCache[contentSha256] = (exeMtime, isValid, ruleReason);
            return (isValid, ruleReason);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return (false, $"failed to inspect .srs rule-set via sing-box: {ex.Message}");
        }
        finally
        {
            try
            {
                if (File.Exists(tempJson))
                {
                    File.Delete(tempJson);
                }
            }
            catch
            {
                // Ignore temp cleanup failure
            }
        }
    }

    private static string? ResolveSingboxExePath(string? overridePath, bool resolveRealSingboxExe)
    {
        if (!string.IsNullOrWhiteSpace(overridePath))
        {
            return File.Exists(overridePath) ? overridePath : null;
        }

        if (!resolveRealSingboxExe)
        {
            return null;
        }

        try
        {
            var coreInfo = CoreInfoManager.Instance.GetCoreInfo(ECoreType.sing_box);
            var exe = CoreInfoManager.Instance.GetCoreExecFile(coreInfo, out _);
            return !string.IsNullOrEmpty(exe) && File.Exists(exe) ? exe : null;
        }
        catch
        {
            return null;
        }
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
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: empty network token");
                    return false;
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
            var dstHasV4 = false;
            var dstHasV6 = false;
            foreach (var rawCidr in item.IpCidr ?? [])
            {
                var token = rawCidr?.Trim();
                if (string.IsNullOrEmpty(token))
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: empty target ip_cidr entry");
                    return false;
                }
                if (!TryParseStrictCidr(token, allowWildcard: false, out var normalizedCidr, out var dstFamily))
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: invalid or wildcard target ip_cidr '{token}'");
                    return false;
                }
                if (dstFamily == AddressFamily.InterNetwork)
                {
                    dstHasV4 = true;
                }
                else if (dstFamily == AddressFamily.InterNetworkV6)
                {
                    dstHasV6 = true;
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

            // 3. Optional source_ip_cidr (distinguish null = unrestricted vs explicitly empty/blank = invalid!)
            List<string>? srcCidrs = null;
            var srcHasV4 = false;
            var srcHasV6 = false;
            if (item.SourceIpCidr is not null)
            {
                if (item.SourceIpCidr.Count == 0)
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule(
                        $"rule #{idx}: source_ip_cidr was specified as empty (omit source restriction or provide valid CIDR)");
                    return false;
                }

                srcCidrs = [];
                foreach (var rawSrc in item.SourceIpCidr)
                {
                    var token = rawSrc?.Trim();
                    if (string.IsNullOrEmpty(token))
                    {
                        error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: empty source_ip_cidr entry");
                        return false;
                    }
                    if (!TryParseStrictCidr(token, allowWildcard: false, out var normalizedSrc, out var srcFamily))
                    {
                        error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: invalid or wildcard source_ip_cidr '{token}'");
                        return false;
                    }
                    if (srcFamily == AddressFamily.InterNetwork)
                    {
                        srcHasV4 = true;
                    }
                    else if (srcFamily == AddressFamily.InterNetworkV6)
                    {
                        srcHasV6 = true;
                    }
                    if (!srcCidrs.Contains(normalizedSrc, StringComparer.Ordinal))
                    {
                        srcCidrs.Add(normalizedSrc);
                    }
                }

                var hasFamilyOverlap = (dstHasV4 && srcHasV4) || (dstHasV6 && srcHasV6);
                if (!hasFamilyOverlap)
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule(
                        $"rule #{idx}: target ip_cidr and source_ip_cidr use incompatible address families (IPv4 vs IPv6) and can never match");
                    return false;
                }

                if (dstHasV4 != srcHasV4 || dstHasV6 != srcHasV6)
                {
                    warnings?.Add(LinuxAutoRedirectTexts.MsgPreMatchBypassShadowsRuleWarning(
                        $"rule #{idx} mixes dual-stack and single-family source/target CIDRs; only the overlapping IP family will match"));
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
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"rule #{idx}: empty port_range entry");
                    return false;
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
            if (line.Length == 0)
            {
                continue;
            }

            var isEnabled = true;
            if (line.StartsWith(DisabledRuleCommentPrefix, StringComparison.OrdinalIgnoreCase))
            {
                isEnabled = false;
                line = line[DisabledRuleCommentPrefix.Length..].Trim();
                if (line.Length == 0)
                {
                    continue;
                }
            }
            else if (line.StartsWith('#'))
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

            if (!TrySplitStrictCsv(segments[0], out var networks))
            {
                error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"line {lineNo}: invalid or empty protocol list");
                return false;
            }
            if (!TrySplitStrictCsv(segments[1], out var dstCidrs))
            {
                error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"line {lineNo}: invalid or empty destination CIDR list");
                return false;
            }
            if (!TrySplitStrictCsv(segments[2], out var rawPorts))
            {
                error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"line {lineNo}: invalid or empty port list");
                return false;
            }

            var ports = new List<int>();
            var portRanges = new List<string>();
            foreach (var portToken in rawPorts)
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
            var seenSrc = false;
            var directFallback = false;
            var seenDirect = false;
            for (var i = 3; i < segments.Length; i++)
            {
                var opt = segments[i];
                if (string.IsNullOrEmpty(opt))
                {
                    error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule(
                        $"line {lineNo}: empty trailing '|'; remove extra pipe separator");
                    return false;
                }
                if (opt.StartsWith("src=", StringComparison.OrdinalIgnoreCase))
                {
                    if (seenSrc)
                    {
                        error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule(
                            $"line {lineNo}: duplicate 'src=' option (combine multiple source CIDRs with commas, e.g. src=a,b)");
                        return false;
                    }
                    seenSrc = true;
                    var rawSrcCsv = opt[4..].Trim();
                    if (!TrySplitStrictCsv(rawSrcCsv, out srcCidrs))
                    {
                        error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule(
                            $"line {lineNo}: 'src=' requires one or more valid CIDRs (omit '|src=...' completely if source is unrestricted)");
                        return false;
                    }
                }
                else if (opt.Equals("direct", StringComparison.OrdinalIgnoreCase)
                         || opt.Equals("outbound=direct", StringComparison.OrdinalIgnoreCase))
                {
                    if (seenDirect)
                    {
                        error = LinuxAutoRedirectTexts.MsgInvalidPreMatchBypassRule($"line {lineNo}: duplicate 'direct' option");
                        return false;
                    }
                    seenDirect = true;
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
                Enabled = isEnabled,
                Network = networks,
                IpCidr = dstCidrs,
                Port = ports.Count > 0 ? ports : null,
                PortRange = portRanges.Count > 0 ? portRanges : null,
                SourceIpCidr = srcCidrs,
                DirectFallback = directFallback,
            });
        }

        // Validate all parsed rules (including disabled ones' syntax via temporary enabled copy so typos are caught).
        var validationCopy = result.Select(r => new TunPreMatchBypassItem
        {
            Enabled = true,
            Network = r.Network,
            IpCidr = r.IpCidr,
            Port = r.Port,
            PortRange = r.PortRange,
            SourceIpCidr = r.SourceIpCidr,
            DirectFallback = r.DirectFallback,
        }).ToList();

        if (!TryBuildPreMatchBypassRules(validationCopy, dnsHijackEnabled, routingItem: null, out _, warnings: null, out error))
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
            if (item is null)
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
            if (!item.Enabled)
            {
                sb.Append(DisabledRuleCommentPrefix).Append(' ');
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
                // Handled by template validation.
            }
        }

        return false;
    }

    /// <summary>
    ///     Strict CIDR parser aligned with sing-box / Go <c>netip.ParsePrefix</c>:
    ///     requires full 4-octet decimal IPv4 (no leading zeros, no POSIX 2/3-part shorthand) or valid IPv6 without zone ID,
    ///     and strict decimal prefix length without leading zeros or trailing characters.
    /// </summary>
    public static bool TryParseStrictCidr(string? raw, bool allowWildcard, out string canonicalCidr, out AddressFamily family)
    {
        canonicalCidr = string.Empty;
        family = AddressFamily.Unspecified;

        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var token = raw.Trim();
        if (token.Length != raw.Length)
        {
            // Callers pass trimmed tokens, but guard against internal control chars.
        }

        var slashIdx = token.IndexOf('/');
        if (slashIdx >= 0 && token.IndexOf('/', slashIdx + 1) >= 0)
        {
            return false;
        }

        var ipPart = slashIdx >= 0 ? token[..slashIdx] : token;
        if (string.IsNullOrEmpty(ipPart) || ipPart.Contains('%'))
        {
            return false;
        }

        IPAddress? ip;
        if (ipPart.Contains(':'))
        {
            if (!IPAddress.TryParse(ipPart, out ip) || ip.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return false;
            }
        }
        else
        {
            var octets = ipPart.Split('.');
            if (octets.Length != 4)
            {
                return false;
            }
            Span<byte> v4Bytes = stackalloc byte[4];
            for (var i = 0; i < 4; i++)
            {
                var oct = octets[i];
                if (oct.Length is < 1 or > 3 || (oct.Length > 1 && oct[0] == '0'))
                {
                    return false;
                }
                for (var c = 0; c < oct.Length; c++)
                {
                    if (oct[c] is < '0' or > '9')
                    {
                        return false;
                    }
                }
                if (!byte.TryParse(oct, NumberStyles.None, CultureInfo.InvariantCulture, out var b))
                {
                    return false;
                }
                v4Bytes[i] = b;
            }
            ip = new IPAddress(v4Bytes);
        }

        family = ip.AddressFamily;
        var maxPrefix = family == AddressFamily.InterNetworkV6 ? 128 : 32;
        int prefixLen;

        if (slashIdx < 0)
        {
            prefixLen = maxPrefix;
        }
        else
        {
            var prefixPart = token[(slashIdx + 1)..];
            if (prefixPart.Length is < 1 or > 3 || (prefixPart.Length > 1 && prefixPart[0] == '0'))
            {
                return false;
            }
            for (var c = 0; c < prefixPart.Length; c++)
            {
                if (prefixPart[c] is < '0' or > '9')
                {
                    return false;
                }
            }
            if (!int.TryParse(prefixPart, NumberStyles.None, CultureInfo.InvariantCulture, out prefixLen))
            {
                return false;
            }
        }

        var minPrefix = allowWildcard ? 0 : 1;
        if (prefixLen < minPrefix || prefixLen > maxPrefix)
        {
            return false;
        }

        canonicalCidr = $"{ip}/{prefixLen.ToString(CultureInfo.InvariantCulture)}";
        return true;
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

    private static bool TrySplitStrictCsv(string raw, out List<string> items)
    {
        items = [];
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var parts = raw.Split(',', StringSplitOptions.TrimEntries);
        foreach (var part in parts)
        {
            if (string.IsNullOrEmpty(part))
            {
                return false;
            }
            items.Add(part);
        }

        return items.Count > 0;
    }

    private static SemanticVersion ResolveEffectiveSingboxVersion(SemanticVersion contextVersion, Version? versionOverride)
    {
        if (versionOverride is not null)
        {
            return new SemanticVersion(
                versionOverride.Major,
                versionOverride.Minor,
                versionOverride.Build >= 0 ? versionOverride.Build : 0);
        }

        return contextVersion ?? SemanticVersion.Zero;
    }

    private static void ValidateSingboxMacCapability(SemanticVersion effectiveVersion, NodeValidatorResult validatorResult)
    {
        if (effectiveVersion.Equals(SemanticVersion.Zero))
        {
            validatorResult.Warnings.Add(LinuxAutoRedirectTexts.MsgSingboxVersionUnknownForMac);
            return;
        }

        if (effectiveVersion < _minMacAndDnsModeVersion)
        {
            validatorResult.Errors.Add(LinuxAutoRedirectTexts.MsgSingboxVersionTooOldForMac(effectiveVersion.ToStandardVersionString()));
        }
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
}
