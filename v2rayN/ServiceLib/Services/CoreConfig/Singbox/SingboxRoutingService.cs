namespace ServiceLib.Services.CoreConfig;

public partial class CoreConfigSingboxService
{
    private void GenRouting()
    {
        try
        {
            _coreConfig.route.final = Global.ProxyTag;
            var simpleDnsItem = context.SimpleDnsItem;

            var defaultDomainResolverTag = Global.SingboxDirectDNSTag;
            var dialDnsStrategy = GetDefaultDomainResolverStrategy();

            var rawDNSItem = context.RawDnsItem;
            if (rawDNSItem is { Enabled: true })
            {
                defaultDomainResolverTag = Global.SingboxLocalDNSTag;
            }
            else if (!simpleDnsItem.Strategy4Freedom.IsNullOrEmpty())
            {
                var directOutbound = _coreConfig.outbounds.FirstOrDefault(o => o.tag == Global.DirectTag);
                directOutbound?.domain_resolver = new()
                {
                    server = defaultDomainResolverTag,
                    strategy = Utils.DomainStrategy4Sbox(simpleDnsItem.Strategy4Freedom),
                };
            }
            _coreConfig.route.default_domain_resolver = new()
            {
                server = defaultDomainResolverTag,
                strategy = dialDnsStrategy
            };

            if (context.IsTunEnabled)
            {
                _coreConfig.route.auto_detect_interface = true;

                var tunRules = JsonUtils.Deserialize<List<Rule4Sbox>>(EmbedUtils.GetEmbedText(Global.TunSingboxRulesFileName));
                if (tunRules != null)
                {
                    _coreConfig.route.rules.AddRange(tunRules);
                }

                // Traffic addressed to the TUN interface's own addresses must never reach an
                // outbound. auto_route hijacks the default route, so `direct` writes such a
                // packet straight back into the TUN, which hands it to the outbound again -
                // an infinite loop that pins a CPU core. Drop instead of rejecting so no
                // ICMP unreachable is generated back towards the same addresses.
                //
                // Match each address on its own, not the prefix it carries. On Linux sing-tun
                // registers Inet4Address[0].Addr().Next() with systemd-resolved as a "~." DNS
                // upstream, and every prefix offered here is a /30 or /126, so carrying the
                // prefix through would cover that resolver address too and drop every system
                // name lookup along with the loop.
                var tunAddresses = _coreConfig.inbounds.FirstOrDefault(i => i.type == "tun")?.address;
                if (tunAddresses?.Count > 0)
                {
                    _coreConfig.route.rules.Add(new()
                    {
                        ip_cidr = [.. tunAddresses.Select(ToSingleAddressPrefix)],
                        action = "reject",
                        method = "drop",
                    });
                }

                var lstDirectExe = BuildRoutingDirectExe();
                if (lstDirectExe.Count > 0)
                {
                    _coreConfig.route.rules.Add(new()
                    {
                        port = [53],
                        action = "hijack-dns",
                        process_path = lstDirectExe,
                    });

                    _coreConfig.route.rules.Add(new()
                    {
                        outbound = Global.DirectTag,
                        process_path = lstDirectExe,
                    });
                }

                // ICMP Routing
                var icmpRouting = _config.TunModeItem.IcmpRouting ?? "";
                if (!Global.TunIcmpRoutingPolicies.Contains(icmpRouting))
                {
                    icmpRouting = Global.TunIcmpRoutingPolicies.First();
                }
                if (icmpRouting == "direct")
                {
                    _coreConfig.route.rules.Add(new()
                    {
                        network = ["icmp"],
                        outbound = Global.DirectTag,
                    });
                }
                else if (icmpRouting != "rule")
                {
                    var rejectMethod = icmpRouting switch
                    {
                        "unreachable" => "default",
                        "drop" => "drop",
                        _ => "reply",
                    };
                    _coreConfig.route.rules.Add(new()
                    {
                        network = ["icmp"],
                        action = "reject",
                        method = rejectMethod,
                    });
                }

                if (context.LinuxTunOptions?.PreMatchBypassRules is { Count: > 0 } preMatchBypassRules)
                {
                    foreach (var bypassRule in preMatchBypassRules)
                    {
                        var cloned = JsonUtils.DeepCopy(bypassRule);
                        if (cloned is not null)
                        {
                            _coreConfig.route.rules.Add(cloned);
                        }
                    }
                }
            }

            var routingItem = context.RoutingItem;
            var routingRules = JsonUtils.Deserialize<List<RulesItem>>(routingItem?.RuleSet) ?? [];
            routingRules = routingRules.Where(it => it.Enabled && it.RuleType != ERuleType.DNS).ToList();

            var disableDnsHijack = string.Equals(_config.TunModeItem.DnsMode, "disabled", StringComparison.OrdinalIgnoreCase);

            if (!disableDnsHijack)
            {
                _coreConfig.route.rules.Add(new()
                {
                    port = [53],
                    action = "hijack-dns",
                });
            }
            if (_config.CoreBasicItem.EnableFinalFragment)
            {
                _coreConfig.route.rules.Add(new()
                {
                    action = "route-options",
                    tls_fragment = new()
                    {
                        segment = true,
                        record = true,
                    },
                });
            }

            var hostsDomains = new List<string>();
            if (rawDNSItem is not { Enabled: true })
            {
                var userHostsMap = Utils.ParseHostsToDictionary(simpleDnsItem.Hosts);
                hostsDomains.AddRange(userHostsMap.Select(kvp => kvp.Key));
                if (simpleDnsItem.UseSystemHosts == true)
                {
                    var systemHostsMap = Utils.GetSystemHosts();
                    hostsDomains.AddRange(systemHostsMap.Select(kvp => kvp.Key));
                }
            }
            if (hostsDomains.Count > 0)
            {
                var hostsResolveRule = new Rule4Sbox
                {
                    action = "resolve",
                };
                var hostsCounter = 0;
                foreach (var host in hostsDomains)
                {
                    var domainRule = new Rule4Sbox();
                    if (!ParseV2Domain(host, domainRule))
                    {
                        continue;
                    }
                    if (domainRule.domain_keyword?.Count > 0 && !host.Contains(':'))
                    {
                        domainRule.domain = domainRule.domain_keyword;
                        domainRule.domain_keyword = null;
                    }
                    if (domainRule.domain?.Count > 0)
                    {
                        hostsResolveRule.domain ??= [];
                        hostsResolveRule.domain.AddRange(domainRule.domain);
                        hostsCounter++;
                    }
                    else if (domainRule.domain_keyword?.Count > 0)
                    {
                        hostsResolveRule.domain_keyword ??= [];
                        hostsResolveRule.domain_keyword.AddRange(domainRule.domain_keyword);
                        hostsCounter++;
                    }
                    else if (domainRule.domain_suffix?.Count > 0)
                    {
                        hostsResolveRule.domain_suffix ??= [];
                        hostsResolveRule.domain_suffix.AddRange(domainRule.domain_suffix);
                        hostsCounter++;
                    }
                    else if (domainRule.domain_regex?.Count > 0)
                    {
                        hostsResolveRule.domain_regex ??= [];
                        hostsResolveRule.domain_regex.AddRange(domainRule.domain_regex);
                        hostsCounter++;
                    }
                    else if (domainRule.geosite?.Count > 0)
                    {
                        hostsResolveRule.geosite ??= [];
                        hostsResolveRule.geosite.AddRange(domainRule.geosite);
                        hostsCounter++;
                    }
                }
                if (hostsCounter > 0)
                {
                    _coreConfig.route.rules.Add(hostsResolveRule);
                }
            }

            _coreConfig.route.rules.Add(new()
            {
                outbound = Global.DirectTag,
                clash_mode = nameof(ERuleMode.Direct),
            });
            _coreConfig.route.rules.Add(new()
            {
                outbound = Global.ProxyTag,
                clash_mode = nameof(ERuleMode.Global),
            });

            var domainStrategy = _config.RoutingBasicItem.DomainStrategy4Singbox.NullIfEmpty();
            if (routingItem != null && routingItem.DomainStrategy4Singbox.IsNotEmpty())
            {
                domainStrategy = routingItem.DomainStrategy4Singbox;
            }
            var resolveRule = new Rule4Sbox
            {
                action = "resolve",
                strategy = domainStrategy,
                route_only = true,
            };
            var routingStrategy = routingItem.DomainStrategy.NullIfEmpty() ?? _config.RoutingBasicItem.DomainStrategy;
            if (routingStrategy == Global.IPOnDemand)
            {
                _coreConfig.route.rules.Add(resolveRule);
            }

            var autoBypassCandidates = new HashSet<Rule4Sbox>(ReferenceEqualityComparer.Instance);
            var sniffingEnabled = _config.Inbound.First().SniffingEnabled;
            if (sniffingEnabled)
            {
                // Pre-match: protocol and domain may be incomplete or missing before sniff.
                // Once any rule depends on sniffed protocol/domain, stop hoisting as soon as a
                // subsequent rule (even IP/port-only) targets a different outbound so it cannot
                // prematurely hijack connections before sniff runs.
                var hasIncompleteRule = false;
                var incompleteRuleOutbound = string.Empty;

                foreach (var rule in routingRules)
                {
                    var mayBeIncomplete = rule.Protocol?.Count > 0 || rule.Domain?.Count > 0;
                    var outboundTag = GenRoutingUserRuleOutbound(rule.OutboundTag ?? Global.ProxyTag);
                    if (hasIncompleteRule && incompleteRuleOutbound != outboundTag)
                    {
                        break;
                    }
                    var preRule = GenRoutingUserRule(rule, outboundTag);
                    if (preRule != null)
                    {
                        autoBypassCandidates.Add(preRule);
                    }
                    if (mayBeIncomplete)
                    {
                        hasIncompleteRule = true;
                        incompleteRuleOutbound = outboundTag;
                    }
                }
            }

            if (sniffingEnabled)
            {
                _coreConfig.route.rules.Add(new()
                {
                    action = "sniff"
                });
                if (!disableDnsHijack)
                {
                    _coreConfig.route.rules.Add(new()
                    {
                        protocol = ["dns"],
                        action = "hijack-dns",
                    });
                }
            }

            var ipRules = new List<RulesItem>();
            foreach (var rule in routingRules)
            {
                var emittedRule = GenRoutingUserRule(rule);
                if (emittedRule != null)
                {
                    autoBypassCandidates.Add(emittedRule);
                }

                if (rule.Ip?.Count > 0)
                {
                    ipRules.Add(rule);
                }
            }
            if (routingStrategy == Global.IPIfNonMatch)
            {
                _coreConfig.route.rules.Add(resolveRule);
                foreach (var item2 in ipRules)
                {
                    GenRoutingUserRule(item2);
                }
            }

            var finalOutboundTag = RoutingRuleUtils.GetFinalOutboundTag(routingItem);
            if (finalOutboundTag == Global.BlockTag)
            {
                // sing-box has no block outbound, an unconditional reject rule is the fallback.
                _coreConfig.route.rules.Add(new()
                {
                    action = "reject",
                });
            }
            else
            {
                _coreConfig.route.final = GenRoutingUserRuleOutbound(finalOutboundTag);
            }

            OptimizeLinuxDirectRulesToKernelBypass(autoBypassCandidates);
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private void OptimizeLinuxDirectRulesToKernelBypass(HashSet<Rule4Sbox> candidateUserRules)
    {
        if (context.LinuxTunOptions is not { AutoBypassDirectRules: true }
            || candidateUserRules.Count == 0
            || _coreConfig.route?.rules is not { Count: > 0 } routeRules)
        {
            return;
        }

        var fakeIpActive = TryCollectActiveFakeIpNetworks(out var fakeIpNetworks);
        ClassifyCustomRulesetsForAutoBypass(
            context.RoutingItem,
            fakeIpActive,
            fakeIpNetworks,
            out var pureIpCustomTags,
            out var nonPureIpCustomTags);

        foreach (var rule in routeRules)
        {
            if (!candidateUserRules.Contains(rule))
            {
                continue;
            }

            if (rule.action is not (null or "route")
                || !string.Equals(rule.outbound, Global.DirectTag, StringComparison.Ordinal))
            {
                continue;
            }

            if (!IsEligiblePureIpBypassRuleTree(
                    rule,
                    isRoot: true,
                    fakeIpActive,
                    fakeIpNetworks,
                    pureIpCustomTags,
                    nonPureIpCustomTags,
                    out var hasPositiveIpCondition)
                || !hasPositiveIpCondition)
            {
                continue;
            }

            // Preserve original rule position, all match conditions, and outbound=direct fallback.
            rule.action = "bypass";
            rule.outbound = Global.DirectTag;
        }
    }

    private bool IsEligiblePureIpBypassRuleTree(
        Rule4Sbox node,
        bool isRoot,
        bool fakeIpActive,
        List<IPNetwork> fakeIpNetworks,
        HashSet<string> pureIpCustomTags,
        HashSet<string> nonPureIpCustomTags,
        out bool hasPositiveIpCondition)
    {
        hasPositiveIpCondition = false;

        if (!isRoot && (node.action is not null || node.outbound is not null))
        {
            return false;
        }

        // Skip negated rules, domain/L7-sniff/process conditions, DNS, and destination/option rewrite rules.
        if (node.invert == true
            || node.domain is { Count: > 0 }
            || node.domain_suffix is { Count: > 0 }
            || node.domain_keyword is { Count: > 0 }
            || node.domain_regex is { Count: > 0 }
            || node.protocol is { Count: > 0 }
            || node.process_name is { Count: > 0 }
            || node.process_path is { Count: > 0 }
            || !string.IsNullOrEmpty(node.override_address)
            || node.override_port is not null
            || node.server is not null
            || node.tls_fragment is not null
            || node.sniffer is { Count: > 0 }
            || node.strategy is not null
            || node.client_subnet is not null
            || node.rewrite_ttl is not null
            || node.rcode is not null
            || node.query_type is { Count: > 0 }
            || node.answer is { Count: > 0 }
            || node.ns is { Count: > 0 }
            || node.extra is { Count: > 0 }
            || node.method is not null
            || node.route_only is not null)
        {
            return false;
        }

        // auto_redirect only intercepts TCP and UDP; skip ICMP or non-TCP/UDP transport rules.
        if (node.network is { Count: > 0 })
        {
            foreach (var net in node.network)
            {
                if (!string.Equals(net, "tcp", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(net, "udp", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }
        }

        // Skip DNS port 53 (both single port and port ranges).
        if (node.port?.Contains(53) == true
            || node.source_port == 53
            || PortRangesCoverPort(node.port_range, 53)
            || PortRangesCoverPort(node.source_port_range, 53))
        {
            return false;
        }

        if (string.Equals(node.type, "logical", StringComparison.OrdinalIgnoreCase))
        {
            if (node.rules is not { Count: > 0 }
                || (!string.Equals(node.mode, "and", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(node.mode, "or", StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }

            var isOr = string.Equals(node.mode, "or", StringComparison.OrdinalIgnoreCase);
            var anyChildHasIp = false;
            var allChildrenHaveIp = true;

            foreach (var child in node.rules)
            {
                if (!IsEligiblePureIpBypassRuleTree(
                        child,
                        isRoot: false,
                        fakeIpActive,
                        fakeIpNetworks,
                        pureIpCustomTags,
                        nonPureIpCustomTags,
                        out var childHasIp))
                {
                    return false;
                }

                anyChildHasIp |= childHasIp;
                allChildrenHaveIp &= childHasIp;
            }

            hasPositiveIpCondition = isOr ? allChildrenHaveIp : anyChildHasIp;
            return hasPositiveIpCondition;
        }

        if (node.type is not (null or "default"))
        {
            return false;
        }

        // geosite-* is only eligible if explicitly backed by a verified pure-IP custom rule-set.
        if (node.geosite is { Count: > 0 })
        {
            foreach (var gs in node.geosite)
            {
                var tag = $"geosite-{gs}";
                if (!pureIpCustomTags.Contains(tag))
                {
                    return false;
                }
                hasPositiveIpCondition = true;
            }
        }

        if (node.geoip is { Count: > 0 })
        {
            foreach (var gi in node.geoip)
            {
                if (string.IsNullOrWhiteSpace(gi))
                {
                    return false;
                }
                if (fakeIpActive && string.Equals(gi, "private", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                var tag = $"geoip-{gi}";
                if (nonPureIpCustomTags.Contains(tag))
                {
                    return false;
                }
                hasPositiveIpCondition = true;
            }
        }

        if (node.rule_set is { Count: > 0 })
        {
            foreach (var tag in node.rule_set)
            {
                if (string.IsNullOrWhiteSpace(tag))
                {
                    return false;
                }
                if (fakeIpActive && string.Equals(tag, "geoip-private", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                if (nonPureIpCustomTags.Contains(tag))
                {
                    return false;
                }
                if (!pureIpCustomTags.Contains(tag)
                    && !tag.StartsWith("geoip-", StringComparison.OrdinalIgnoreCase)
                    && context.LinuxTunOptions?.VerifiedExcludeRulesets?.ContainsKey(tag) != true)
                {
                    return false;
                }
                hasPositiveIpCondition = true;
            }
        }

        if (node.ip_is_private == true)
        {
            if (fakeIpActive)
            {
                return false;
            }
            hasPositiveIpCondition = true;
        }

        if (node.source_ip_is_private == true)
        {
            hasPositiveIpCondition = true;
        }

        if (node.ip_cidr is { Count: > 0 })
        {
            foreach (var rawCidr in node.ip_cidr)
            {
                if (!LinuxTunValidator.TryParseStrictCidr(rawCidr?.Trim(), allowWildcard: false, out var canonical, out _))
                {
                    return false;
                }
                if (fakeIpActive
                    && IPNetwork.TryParse(canonical, out var cidrNet)
                    && fakeIpNetworks.Any(fk => IpNetworksOverlap(cidrNet, fk)))
                {
                    return false;
                }
            }
            hasPositiveIpCondition = true;
        }

        if (node.source_ip_cidr is { Count: > 0 })
        {
            foreach (var rawSrc in node.source_ip_cidr)
            {
                if (!LinuxTunValidator.TryParseStrictCidr(rawSrc?.Trim(), allowWildcard: false, out _, out _))
                {
                    return false;
                }
            }
            hasPositiveIpCondition = true;
        }

        return true;
    }

    private bool TryCollectActiveFakeIpNetworks(out List<IPNetwork> networks)
    {
        networks = [];

        if (context.RawDnsItem is { Enabled: true } rawDns && !string.IsNullOrWhiteSpace(rawDns.TunDNS.NullIfEmpty() ?? rawDns.NormalDNS))
        {
            var rawText = context.IsTunEnabled && !string.IsNullOrWhiteSpace(rawDns.TunDNS)
                ? rawDns.TunDNS
                : rawDns.NormalDNS;
            if (!string.IsNullOrWhiteSpace(rawText)
                && rawText.Contains("fakeip", StringComparison.OrdinalIgnoreCase))
            {
                if (IPNetwork.TryParse(Global.FakeIPRanges.First(), out var defV4))
                {
                    networks.Add(defV4);
                }
                if (IPNetwork.TryParse(Global.FakeIPv6Ranges.First(), out var defV6))
                {
                    networks.Add(defV6);
                }
                return true;
            }
            return false;
        }

        if (context.SimpleDnsItem?.FakeIP != true)
        {
            return false;
        }

        var v4Range = context.SimpleDnsItem.FakeIPRange.NullIfEmpty() ?? Global.FakeIPRanges.First();
        if (IPNetwork.TryParse(v4Range, out var v4Net))
        {
            networks.Add(v4Net);
        }

        if (context.SimpleDnsItem.FakeIPv6 == true && context.SimpleDnsItem.BlockAAAAQuery != true)
        {
            if (FakeIPUtils.TryParseIPv6Range(context.SimpleDnsItem.FakeIPv6Range, out var v6Range, out _)
                && IPNetwork.TryParse(v6Range, out var v6Net))
            {
                networks.Add(v6Net);
            }
        }

        return true;
    }

    private void ClassifyCustomRulesetsForAutoBypass(
        RoutingItem? routingItem,
        bool fakeIpActive,
        List<IPNetwork> fakeIpNetworks,
        out HashSet<string> pureIpCustomTags,
        out HashSet<string> nonPureIpCustomTags)
    {
        pureIpCustomTags = new HashSet<string>(StringComparer.Ordinal);
        nonPureIpCustomTags = new HashSet<string>(StringComparer.Ordinal);

        if (context.LinuxTunOptions?.VerifiedExcludeRulesets is { Count: > 0 } verifiedMap)
        {
            foreach (var tag in verifiedMap.Keys)
            {
                pureIpCustomTags.Add(tag);
            }
        }

        if (routingItem is null || routingItem.CustomRulesetPath4Singbox.IsNullOrEmpty())
        {
            return;
        }

        try
        {
            var rawPath = routingItem.CustomRulesetPath4Singbox;
            var content = File.Exists(rawPath)
                ? File.ReadAllText(rawPath)
                : (File.Exists(Utils.GetConfigPath(rawPath))
                    ? File.ReadAllText(Utils.GetConfigPath(rawPath))
                    : EmbedUtils.LoadResource(rawPath));

            if (string.IsNullOrWhiteSpace(content) || JsonNode.Parse(content) is not JsonArray arr)
            {
                return;
            }

            foreach (var entry in arr.OfType<JsonObject>())
            {
                _ = entry.Count;
                if (entry["tag"] is not JsonValue tv || tv.GetValueKind() != JsonValueKind.String || !tv.TryGetValue<string>(out var rawTag))
                {
                    continue;
                }
                var tag = rawTag?.Trim();
                if (string.IsNullOrEmpty(tag))
                {
                    continue;
                }

                var rsType = entry["type"] is JsonValue typeVal && typeVal.GetValueKind() == JsonValueKind.String && typeVal.TryGetValue<string>(out var ts)
                    ? ts?.Trim()
                    : null;

                var isPureIp = false;
                if (string.Equals(rsType, "inline", StringComparison.OrdinalIgnoreCase))
                {
                    isPureIp = IsCustomRulesJsonArrayEligibleForBypass(entry["rules"], fakeIpActive, fakeIpNetworks);
                }
                else if (string.Equals(rsType, "local", StringComparison.OrdinalIgnoreCase))
                {
                    var fmt = entry["format"] is JsonValue fv && fv.GetValueKind() == JsonValueKind.String && fv.TryGetValue<string>(out var fs)
                        ? fs?.Trim().ToLowerInvariant()
                        : null;
                    var pathStr = entry["path"] is JsonValue pv && pv.GetValueKind() == JsonValueKind.String && pv.TryGetValue<string>(out var ps)
                        ? ps?.Trim()
                        : null;
                    var resolved = TryResolveCustomLocalFile(pathStr);
                    if (!string.IsNullOrEmpty(resolved))
                    {
                        if (fmt == "source")
                        {
                            var rootObj = JsonNode.Parse(File.ReadAllText(resolved)) as JsonObject;
                            isPureIp = rootObj is not null && IsCustomRulesJsonArrayEligibleForBypass(rootObj["rules"], fakeIpActive, fakeIpNetworks);
                        }
                        else if (fmt == "binary")
                        {
                            if (pureIpCustomTags.Contains(tag))
                            {
                                isPureIp = true;
                            }
                            else if (tag.StartsWith("geoip-", StringComparison.OrdinalIgnoreCase))
                            {
                                isPureIp = !(fakeIpActive && string.Equals(tag, "geoip-private", StringComparison.OrdinalIgnoreCase));
                            }
                            else
                            {
                                isPureIp = !fakeIpActive && LinuxTunValidator.TryCheckPureIpBinarySrsWithInstalledSingbox(resolved);
                            }
                        }
                    }
                }
                else if (string.Equals(rsType, "remote", StringComparison.OrdinalIgnoreCase))
                {
                    isPureIp = tag.StartsWith("geoip-", StringComparison.OrdinalIgnoreCase)
                               && !(fakeIpActive && string.Equals(tag, "geoip-private", StringComparison.OrdinalIgnoreCase));
                }

                if (isPureIp)
                {
                    pureIpCustomTags.Add(tag);
                    nonPureIpCustomTags.Remove(tag);
                }
                else
                {
                    nonPureIpCustomTags.Add(tag);
                    pureIpCustomTags.Remove(tag);
                }
            }
        }
        catch
        {
            // Malformed custom rule-set JSON is reported by validator; conservatively skip unclassified overrides.
        }
    }

    private bool IsCustomRulesJsonArrayEligibleForBypass(JsonNode? rulesNode, bool fakeIpActive, List<IPNetwork> fakeIpNetworks)
    {
        if (rulesNode is not JsonArray arr || arr.Count == 0)
        {
            return false;
        }

        try
        {
            var rules = JsonUtils.Deserialize<List<Rule4Sbox>>(arr.ToJsonString());
            if (rules is not { Count: > 0 })
            {
                return false;
            }

            var emptySet = new HashSet<string>(StringComparer.Ordinal);
            foreach (var r in rules)
            {
                if (!IsEligiblePureIpBypassRuleTree(r, isRoot: false, fakeIpActive, fakeIpNetworks, emptySet, emptySet, out var hasIp)
                    || !hasIp)
                {
                    return false;
                }
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string? TryResolveCustomLocalFile(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath) || rawPath.Contains('\0'))
        {
            return null;
        }

        try
        {
            if (Path.IsPathRooted(rawPath))
            {
                var full = Path.GetFullPath(rawPath);
                return File.Exists(full) ? full : null;
            }

            foreach (var candidate in new[] { Utils.GetConfigPath(rawPath), Utils.GetBinConfigPath(rawPath), rawPath })
            {
                var full = Path.GetFullPath(candidate);
                if (File.Exists(full))
                {
                    return full;
                }
            }
        }
        catch
        {
        }
        return null;
    }

    private static bool PortRangesCoverPort(List<string>? ranges, int targetPort)
    {
        if (ranges is not { Count: > 0 })
        {
            return false;
        }

        foreach (var raw in ranges)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }
            var parts = raw.Split([':', '-']);
            if (parts.Length == 2
                && int.TryParse(parts[0], out var s)
                && int.TryParse(parts[1], out var e)
                && targetPort >= s
                && targetPort <= e)
            {
                return true;
            }
        }
        return false;
    }

    private static bool IpNetworksOverlap(IPNetwork a, IPNetwork b)
    {
        return a.BaseAddress.AddressFamily == b.BaseAddress.AddressFamily
               && (a.Contains(b.BaseAddress) || b.Contains(a.BaseAddress));
    }

    private static string ToSingleAddressPrefix(string address)
    {
        var addr = address.Split('/').First();
        return IPAddress.TryParse(addr, out var ip)
            ? $"{addr}/{(ip.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32)}"
            : address;
    }

    private List<string> BuildRoutingDirectExe()
    {
        var directExeSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var allCoreInfo = CoreInfoManager.Instance.GetCoreInfo();

        foreach (var coreConfig in allCoreInfo)
        {
            if (!context.ProtectCoreTypeList.Contains(coreConfig.CoreType))
            {
                continue;
            }
            if (coreConfig.CoreType == ECoreType.v2rayN)
            {
                continue;
            }
            if (coreConfig.CoreExes == null)
            {
                continue;
            }
            //foreach (var baseExeName in coreConfig.CoreExes)
            //{
            //    directExeSet.Add(Utils.GetExeName(baseExeName));
            //}
            var exePath = CoreInfoManager.Instance.GetCoreExecFile(coreConfig, out _);
            if (!exePath.IsNullOrEmpty())
            {
                directExeSet.Add(exePath);
            }
        }

        return directExeSet.ToList();
    }

    private Rule4Sbox? GenRoutingUserRule(RulesItem? item, string? outboundTag = null)
    {
        try
        {
            if (item == null)
            {
                return null;
            }
            outboundTag ??= GenRoutingUserRuleOutbound(item.OutboundTag ?? Global.ProxyTag);
            var rules = _coreConfig.route.rules;

            var baseRule = new Rule4Sbox();
            if (!item.Port.IsNullOrEmpty())
            {
                var portRanges = item.Port.Split(',').Where(it => it.Contains('-')).Select(it => it.Replace("-", ":")).ToList();
                var ports = item.Port.Split(',').Where(it => !it.Contains('-')).Select(it => it.ToInt()).ToList();

                baseRule.port_range = portRanges.Count > 0 ? portRanges : null;
                baseRule.port = ports.Count > 0 ? ports : null;
            }
            if (!item.Network.IsNullOrEmpty())
            {
                baseRule.network = Utils.String2List(item.Network);
            }
            baseRule.protocol = item.Protocol.NullIfEmpty();
            baseRule.inbound = item.InboundTag.NullIfEmpty();

            var conditions = new List<Rule4Sbox>();
            var domainRule = BuildDomainRule(item.Domain);
            if (domainRule != null)
            {
                conditions.Add(domainRule);
            }
            var ipRule = BuildIpRule(item.Ip);
            if (ipRule != null)
            {
                conditions.Add(ipRule);
            }
            var processRules = BuildProcessRules(item.Process);
            if (processRules.Count == 1)
            {
                conditions.Add(processRules[0]);
            }
            else if (processRules.Count > 1)
            {
                conditions.Add(new Rule4Sbox
                {
                    type = "logical",
                    mode = "or",
                    rules = processRules,
                });
            }

            var hasBaseCondition = baseRule.port != null
                || baseRule.port_range != null
                || baseRule.network != null
                || baseRule.protocol != null
                || baseRule.inbound != null;

            if (conditions.Count == 0)
            {
                if (hasBaseCondition)
                {
                    ApplyOutbound(baseRule, outboundTag);
                    rules.Add(baseRule);
                }
                return baseRule;
            }

            if (conditions.Count == 1)
            {
                var condition = conditions[0];
                if (condition.type != "logical" && condition.invert != true)
                {
                    MergeBaseCondition(condition, baseRule);
                    ApplyOutbound(condition, outboundTag);
                    rules.Add(condition);
                    return condition;
                }
                if (!hasBaseCondition)
                {
                    ApplyOutbound(condition, outboundTag);
                    rules.Add(condition);
                    return condition;
                }
            }

            // sing-box ORs domain and IP within a single default rule, so an AND
            // between them (and the process match) needs a logical rule.
            var subRules = new List<Rule4Sbox>(conditions.Count + 1);
            if (hasBaseCondition)
            {
                subRules.Add(baseRule);
            }
            subRules.AddRange(conditions);

            var logicalRule = new Rule4Sbox
            {
                type = "logical",
                mode = "and",
                rules = subRules,
            };
            ApplyOutbound(logicalRule, outboundTag);
            rules.Add(logicalRule);
            return logicalRule;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
        return null;
    }

    private static Rule4Sbox? BuildDomainRule(List<string>? domains)
    {
        if (domains is not { Count: > 0 })
        {
            return null;
        }
        var rule = new Rule4Sbox();
        var count = 0;
        foreach (var domain in domains)
        {
            if (ParseV2Domain(domain, rule))
            {
                count++;
            }
        }
        if (count > 0)
        {
            return rule;
        }
        return null;
    }

    private static Rule4Sbox? BuildIpRule(List<string>? ips)
    {
        if (ips is not { Count: > 0 })
        {
            return null;
        }

        var negativeIps = ips.Where(it => it.StartsWith('!')).ToList();
        var positiveRule = new Rule4Sbox();
        var positiveCount = 0;
        foreach (var ip in ips.Except(negativeIps))
        {
            if (ParseV2Address(ip, positiveRule))
            {
                positiveCount++;
            }
        }

        var negativeRule = new Rule4Sbox();
        var negativeCount = 0;
        foreach (var it in negativeIps)
        {
            // Remove first '!' and trim spaces
            var ip = it[1..].Trim();
            if (ParseV2Address(ip, negativeRule))
            {
                negativeCount++;
            }
        }

        if (positiveCount == 0 && negativeCount == 0)
        {
            return null;
        }
        if (negativeCount == 0)
        {
            return positiveRule;
        }

        negativeRule.invert = true;
        if (positiveCount == 0)
        {
            return negativeRule;
        }

        return new Rule4Sbox
        {
            type = "logical",
            mode = "or",
            rules = [positiveRule, negativeRule],
        };
    }

    private static List<Rule4Sbox> BuildProcessRules(List<string>? processes)
    {
        var result = new List<Rule4Sbox>();
        if (processes is not { Count: > 0 })
        {
            return result;
        }
        var nameRule = new Rule4Sbox();
        var pathRule = new Rule4Sbox();
        foreach (var process in processes)
        {
            // sing-box doesn't support this, fall back to process name match
            if (process is "self/" or "xray/")
            {
                (nameRule.process_name ??= []).Add(Utils.GetExeName("sing-box"));
                continue;
            }

            if (process.Contains('/') || process.Contains('\\'))
            {
                var procPath = process;
                if (Utils.IsWindows())
                {
                    procPath = procPath.Replace('/', '\\');
                }
                (pathRule.process_path ??= []).Add(procPath);
                continue;
            }

            // sing-box strictly matches the exe suffix on Windows
            (nameRule.process_name ??= []).Add(Utils.GetExeName(process));
        }

        if (nameRule.process_name?.Count > 0)
        {
            result.Add(nameRule);
        }
        if (pathRule.process_path?.Count > 0)
        {
            result.Add(pathRule);
        }
        return result;
    }

    private static void MergeBaseCondition(Rule4Sbox condition, Rule4Sbox baseRule)
    {
        condition.port = baseRule.port;
        condition.port_range = baseRule.port_range;
        condition.network = baseRule.network;
        condition.protocol = baseRule.protocol;
        condition.inbound = baseRule.inbound;
    }

    private static void ApplyOutbound(Rule4Sbox rule, string? outboundTag)
    {
        if (outboundTag == Global.BlockTag)
        {
            rule.action = "reject";
        }
        else
        {
            rule.outbound = outboundTag;
        }
    }

    private static bool ParseV2Domain(string domain, Rule4Sbox rule)
    {
        if (domain.StartsWith('#') || domain.StartsWith("ext:") || domain.StartsWith("ext-domain:"))
        {
            return false;
        }
        else if (domain.StartsWith(Global.GeoSitePrefix))
        {
            rule.geosite ??= [];
            rule.geosite?.Add(domain[Global.GeoSitePrefix.Length..]);
        }
        else if (domain.StartsWith("regexp:"))
        {
            rule.domain_regex ??= [];
            rule.domain_regex?.Add(domain.Replace(Global.RoutingRuleComma, ",").Substring(7));
        }
        else if (domain.StartsWith("domain:"))
        {
            rule.domain_suffix ??= [];
            rule.domain_suffix?.Add(domain.Substring(7));
        }
        else if (domain.StartsWith("full:"))
        {
            rule.domain ??= [];
            rule.domain?.Add(domain.Substring(5));
        }
        else if (domain.StartsWith("keyword:"))
        {
            rule.domain_keyword ??= [];
            rule.domain_keyword?.Add(domain.Substring(8));
        }
        else if (domain.StartsWith("dotless:"))
        {
            rule.domain_keyword ??= [];
            rule.domain_keyword?.Add(domain.Substring(8));
        }
        else
        {
            rule.domain_keyword ??= [];
            rule.domain_keyword?.Add(domain);
        }
        return true;
    }

    private static bool ParseV2Address(string address, Rule4Sbox rule)
    {
        if (address.StartsWith("ext:") || address.StartsWith("ext-ip:"))
        {
            return false;
        }
        else if (address.Equals($"{Global.GeoIPPrefix}private"))
        {
            rule.ip_is_private = true;
        }
        else if (address.StartsWith(Global.GeoIPPrefix))
        {
            rule.geoip ??= [];
            rule.geoip?.Add(address[Global.GeoIPPrefix.Length..]);
        }
        else
        {
            rule.ip_cidr ??= [];
            rule.ip_cidr?.Add(address);
        }
        return true;
    }

    private string GenRoutingUserRuleOutbound(string outboundTag)
    {
        if (Global.OutboundTags.Contains(outboundTag))
        {
            return outboundTag;
        }

        var node = context.AllProxiesMap.GetValueOrDefault($"remark:{outboundTag}");

        if (node == null
            || (!Global.SingboxSupportConfigType.Contains(node.ConfigType)
            && !node.ConfigType.IsGroupType()
            && node.ConfigType is not EConfigType.Outbound))
        {
            return Global.ProxyTag;
        }

        var tag = $"{node.IndexId}-{Global.ProxyTag}-{node.Remarks}";
        if (_coreConfig.outbounds.Any(o => o.tag.StartsWith(tag))
            || (_coreConfig.endpoints != null && _coreConfig.endpoints.Any(e => e.tag.StartsWith(tag))))
        {
            return tag;
        }

        var proxyOutbounds = new CoreConfigSingboxService(context with { Node = node, }).BuildAllProxyOutbounds(tag);
        FillRangeProxy(proxyOutbounds, _coreConfig, false);

        return tag;
    }

    private string? GetDefaultDomainResolverStrategy()
    {
        var rawDNSItem = context.RawDnsItem;
        if (rawDNSItem is { Enabled: true })
        {
            return rawDNSItem.DomainStrategy4Freedom.IsNullOrEmpty() ? null : rawDNSItem.DomainStrategy4Freedom;
        }

        return Utils.DomainStrategy4Sbox(context.SimpleDnsItem.Strategy4ProxyDial);
    }
}
