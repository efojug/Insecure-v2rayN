using System.IO.Compression;

namespace ServiceLib.Tests.CoreConfig.Singbox;

public class CoreConfigSingboxRoutingTests : CoreConfigSingboxServiceTestsBase
{
    [Test]
    public async Task GenerateClientConfigContent_SniffPreMatch_ShouldNotHoistSubsequentIpDirectRuleAheadOfDomainProxy()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        config.Inbound.First().SniffingEnabled = true;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-sniff", "sniff-node");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsTunEnabled = true,
            RoutingItem = new RoutingItem
            {
                Id = "r-sniff-order",
                Remarks = "sniff-order",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.ProxyTag,
                        Domain = ["domain:example.org"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Ip = ["198.51.100.0/24"],
                    },
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            },
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        // L3 bridge outbound must never be generated
        await cfg.outbounds.Any(o => o.type == "bridge" || o.tag == Global.SingboxBridgeTag).Should().BeFalse();

        var sniffIdx = cfg.route.rules.FindIndex(r => r.action == "sniff");
        var ipDirectIdx = cfg.route.rules.FindIndex(r =>
            r.outbound == Global.DirectTag && r.ip_cidr?.Contains("198.51.100.0/24") == true);
        var postSniffDomainIdx = cfg.route.rules.FindLastIndex(r =>
            r.outbound == Global.ProxyTag && r.domain_suffix?.Contains("example.org") == true);

        await (sniffIdx > 0).Should().BeTrue();
        // IP direct rule MUST NOT be hoisted before sniff, and must appear after post-sniff domain proxy rule!
        await (ipDirectIdx > sniffIdx).Should().BeTrue();
        await (ipDirectIdx > postSniffDomainIdx).Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_RoutingRule_ShouldCombineDomainIpAndProcessIntoLogicalAnd()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-combine-1",
                Remarks = "combine-conditions",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Port = "443",
                        Domain = ["full:combined.example.com"],
                        Ip = ["geoip:cn"],
                        Process = ["browser"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        var combinedRules = cfg.route.rules
            .Where(r => r.type == "logical" && r.mode == "and" && r.outbound == Global.DirectTag)
            .ToList();
        //await combinedRules.Count.Should().BeEqualTo(1);

        var subRules = combinedRules[0].rules!;
        await subRules.Should().Contain(r => r.domain != null && r.domain.Contains("combined.example.com"));
        await subRules.Should().Contain(r => r.rule_set != null && r.rule_set.Contains("geoip-cn") && r.geoip == null);
        await subRules.Should().Contain(r => r.process_name != null && r.process_name.Contains(Utils.GetExeName("browser")));
        await subRules.Should().Contain(r => r.port != null && r.port.Contains(443));
        await (cfg.route.rule_set ?? []).Should().Contain(rs => rs.tag == "geoip-cn");

        // the conditions must not be emitted as separate top-level rules (that would be OR semantics)
        await cfg.route.rules.Any(r => r.domain != null && r.domain.Contains("combined.example.com")).Should().BeFalse();
        await cfg.route.rules.Any(r => r.geoip != null).Should().BeFalse();
        await cfg.route.rules.Any(r => r.rule_set != null && r.rule_set.Contains("geoip-cn")).Should().BeFalse();
        await cfg.route.rules.Any(r => r.process_name != null).Should().BeFalse();
    }

    [Test]
    public async Task GenerateClientConfigContent_RoutingRule_ShouldKeepNegatedIpInsideLogicalAnd()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-combine-2",
                Remarks = "combine-negated-ip",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Domain = ["full:negated.example.com"],
                        Ip = ["geoip:cn", "!1.1.1.1"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        var combined = cfg.route.rules
            .First(r => r.type == "logical" && r.mode == "and" && r.outbound == Global.DirectTag);
        var subRules = combined.rules!;

        await subRules.Should().Contain(r => r.domain != null && r.domain.Contains("negated.example.com"));

        var ipRule = subRules.First(r => r.type == "logical" && r.mode == "or");
        var ipSubRules = ipRule.rules!;
        await ipSubRules.Should().Contain(r => r.rule_set != null && r.rule_set.Contains("geoip-cn") && r.geoip == null);
        await ipSubRules.Should().Contain(r => r.invert == true && r.ip_cidr != null && r.ip_cidr.Contains("1.1.1.1"));
        await (cfg.route.rule_set ?? []).Should().Contain(rs => rs.tag == "geoip-cn");
    }

    [Test]
    public async Task GenerateClientConfigContent_RoutingRule_NegatedIpWithBaseCondition_ShouldWrapInLogicalAndAndConvertRuleset()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-neg-ip-port",
                Remarks = "negated-ip-with-port",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Port = "443",
                        Network = "tcp",
                        Ip = ["!geoip:cn"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        var combined = cfg.route.rules
            .First(r => r.type == "logical" && r.mode == "and" && r.outbound == Global.DirectTag);
        var subRules = combined.rules!;
        await subRules.Should().Contain(r => r.invert != true && r.port != null && r.port.Contains(443) && r.network != null && r.network.Contains("tcp"));
        await subRules.Should().Contain(r => r.invert == true && r.port == null && r.network == null && r.geoip == null && r.rule_set != null && r.rule_set.Contains("geoip-cn"));
        await (cfg.route.rule_set ?? []).Should().Contain(rs => rs.tag == "geoip-cn");
    }

    [Test]
    public async Task GenerateClientConfigContent_RoutingRule_NegatedIpWithoutBaseCondition_ShouldStayFlatAndConvertRuleset()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-neg-ip-flat",
                Remarks = "negated-ip-flat",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Ip = ["!geoip:cn"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        var flatRule = cfg.route.rules
            .First(r => r.type == null && r.invert == true && r.outbound == Global.DirectTag);
        await (flatRule.geoip is null).Should().BeTrue();
        await (flatRule.rule_set ?? []).Should().Contain("geoip-cn");
        await (cfg.route.rule_set ?? []).Should().Contain(rs => rs.tag == "geoip-cn");
    }

    [Test]
    public async Task GenerateClientConfigContent_RoutingRule_CombinedGeositeAndGeoip_ShouldConvertBothNestedRulesets()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-combine-geo",
                Remarks = "combine-geosite-geoip",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Domain = ["geosite:cn"],
                        Ip = ["geoip:cn", "!1.1.1.1"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        var combined = cfg.route.rules
            .First(r => r.type == "logical" && r.mode == "and" && r.outbound == Global.DirectTag);
        var subRules = combined.rules!;
        await subRules.Should().Contain(r => r.geosite == null && r.rule_set != null && r.rule_set.Contains("geosite-cn"));
        var ipLogical = subRules.First(r => r.type == "logical" && r.mode == "or");
        await ipLogical.rules!.Should().Contain(r => r.geoip == null && r.rule_set != null && r.rule_set.Contains("geoip-cn"));
        await (cfg.route.rule_set ?? []).Should().Contain(rs => rs.tag == "geosite-cn");
        await (cfg.route.rule_set ?? []).Should().Contain(rs => rs.tag == "geoip-cn");
    }

    [Test]
    public async Task GenerateClientConfigContent_RoutingSplit_DirectAndBlock_ShouldApplyRules()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-split-1",
                Remarks = "split-direct-block",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Domain = ["full:direct.example.com"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.BlockTag,
                        Domain = ["full:block.example.com"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        var hasDirectRule = cfg.route.rules.Any(r =>
            r.domain != null
            && r.domain.Contains("direct.example.com")
            && r.outbound == Global.DirectTag);
        await hasDirectRule.Should().BeTrue();

        var hasBlockRule = cfg.route.rules.Any(r =>
            r.domain != null
            && r.domain.Contains("block.example.com")
            && r.action == "reject");
        await hasBlockRule.Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_RoutingRule_PortListWithSpaces_ShouldTrimPortRanges()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-port-spaces",
                Remarks = "port-spaces",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Port = "80, 443, 1000-2000, 3000-4000",
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        var portRule = cfg.route.rules.First(r => r.port_range != null && r.outbound == Global.DirectTag);
        await string.Join(",", portRule.port_range!).Should().BeEqualTo("1000:2000,3000:4000");
        await string.Join(",", portRule.port!).Should().BeEqualTo("80,443");
    }

    [Test]
    public async Task GenerateClientConfigContent_RoutingSplit_ByRemark_ShouldGenerateTargetOutbound()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var routeNode = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-route", "route-node");

        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-split-2",
                Remarks = "split-remark",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = routeNode.Remarks,
                        Domain = ["full:route.example.com"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };
        context.AllProxiesMap[$"remark:{routeNode.Remarks}"] = routeNode;

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        var expectedPrefix = $"{routeNode.IndexId}-{Global.ProxyTag}-{routeNode.Remarks}";

        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith(expectedPrefix, StringComparison.Ordinal));

        var hasRouteRule = cfg.route.rules.Any(r =>
            r.domain != null
            && r.domain.Contains("route.example.com")
            && (r.outbound ?? string.Empty).StartsWith(expectedPrefix, StringComparison.Ordinal));
        await hasRouteRule.Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_FinalOutboundTag_ShouldSetRouteFinal()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-final-1",
                Remarks = "final-direct",
                RuleSet = "[]",
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
                FinalOutboundTag = Global.DirectTag,
            }
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        await cfg.route.final.Should().BeEqualTo(Global.DirectTag);
    }

    [Test]
    public async Task GenerateClientConfigContent_FinalOutboundBlock_ShouldAppendRejectRule()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-final-2",
                Remarks = "final-block",
                RuleSet = "[]",
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
                FinalOutboundTag = Global.BlockTag,
            }
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        await cfg.route.final.Should().BeEqualTo(Global.ProxyTag);
        var lastRule = cfg.route.rules.Last();
        await lastRule.action.Should().BeEqualTo("reject");
        await string.IsNullOrEmpty(lastRule.outbound).Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_FinalOutboundByRemark_ShouldGenerateTargetOutbound()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var finalNode = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-final", "final-node");

        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-final-3",
                Remarks = "final-remark",
                RuleSet = "[]",
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
                FinalOutboundTag = finalNode.Remarks,
            }
        };
        context.AllProxiesMap[$"remark:{finalNode.Remarks}"] = finalNode;

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        var expectedPrefix = $"{finalNode.IndexId}-{Global.ProxyTag}-{finalNode.Remarks}";
        await cfg.outbounds.Should().Contain(o => o.tag.StartsWith(expectedPrefix, StringComparison.Ordinal));
        await (cfg.route.final ?? string.Empty).StartsWith(expectedPrefix, StringComparison.Ordinal).Should().BeTrue();
    }

    //[Test]
    //[Arguments(Global.AsIs, Global.IPOnDemand, 1)]
    //[Arguments(Global.AsIs, Global.IPIfNonMatch, 2)]
    //[Arguments(Global.IPOnDemand, "", 1)]
    //[Arguments(Global.IPOnDemand, Global.AsIs, 0)]
    //public async Task GenerateClientConfigContent_RoutingDomainStrategy_ShouldOverrideGlobalStrategy(
    //    string globalStrategy, string routingStrategy, int expected)
    //{
    //    var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
    //    config.RoutingBasicItem.DomainStrategy = globalStrategy;
    //    CoreConfigTestFactory.BindAppManagerConfig(config);

    //    var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
    //    var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
    //    {
    //        RoutingItem = new RoutingItem
    //        {
    //            Id = "r-strategy",
    //            Remarks = "routing-strategy",
    //            RuleSet = JsonUtils.Serialize(new List<RulesItem>
    //            {
    //                new()
    //                {
    //                    Enabled = true,
    //                    RuleType = ERuleType.Routing,
    //                    OutboundTag = Global.DirectTag,
    //                    Ip = ["10.1.0.0/16"],
    //                }
    //            }),
    //            DomainStrategy = routingStrategy,
    //            DomainStrategy4Singbox = string.Empty,
    //        }
    //    };

    //    var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

    //    await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
    //    var rules = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!.route.rules;
    //    var resolveIndex = rules.FindIndex(r => r.action == "resolve");
    //    var ipIndex = rules.FindIndex(r => r.ip_cidr?.Contains("10.1.0.0/16") == true);

    //    // 0: never resolved, 1: resolved before the IP rule, 2: resolved after the first pass
    //    var actual = resolveIndex < 0 ? 0 : resolveIndex < ipIndex ? 1 : 2;
    //    await actual.Should().BeEqualTo(expected);
    //}

    [Test]
    public async Task GenerateClientConfigContent_LinuxTunRouteExcludeAddressSet_ShouldDefineVerifiedIpRulesetsWithoutDuplicates()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"v2rayn-tun-rs-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var localSrsFile = Path.Combine(tempDir, "lan-only-ipset.srs");
            var sharedGeoIpSrsFile = Path.Combine(tempDir, "geoip-shared-lan.srs");
            await WriteValidTestSrsStubAsync(localSrsFile);
            await WriteValidTestSrsStubAsync(sharedGeoIpSrsFile);

            var localSourceRuleset = Path.Combine(tempDir, "local-pure-ip.json");
            await File.WriteAllTextAsync(localSourceRuleset, """
                {
                  "version": 2,
                  "rules": [
                    { "type": "default", "ip_cidr": "203.0.113.0/24" }
                  ]
                }
                """);

            var customRulesetFile = Path.Combine(tempDir, "custom-rulesets.json");
            await File.WriteAllTextAsync(customRulesetFile, $$"""
                [
                  {
                    "tag": "tun-inline-ipset",
                    "type": "inline",
                    "rules": [
                      { "ip_cidr": ["198.51.100.0/24", "2001:db8:10::/48"] }
                    ]
                  },
                  {
                    "tag": "tun-local-src-ipset",
                    "type": "local",
                    "format": "source",
                    "path": "{{localSourceRuleset.Replace("\\", "\\\\")}}"
                  }
                ]
                """);

            var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            config.TunModeItem.EnableTun = true;
            config.TunModeItem.AutoRoute = true;
            config.TunModeItem.AutoRedirect = true;
            config.TunModeItem.RouteExcludeAddressSet = ["lan-only-ipset", "geoip-shared-lan", "tun-inline-ipset", "tun-local-src-ipset"];
            CoreConfigTestFactory.BindAppManagerConfig(config);

            var routingItem = new RoutingItem
            {
                Id = "r-tun-rs",
                Remarks = "tun-rs",
                CustomRulesetPath4Singbox = customRulesetFile,
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Ip = ["geoip:shared-lan"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            };

            var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
            var baseCtx = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
            {
                IsLinux = true,
                IsWindows = false,
                IsTunEnabled = true,
                RoutingItem = routingItem,
            };
            var validator = NodeValidatorResult.Empty();
            var ctx = LinuxTunValidator.ValidateAndBuildSnapshot(
                baseCtx,
                validator,
                hasIndependentPreCore: false,
                singboxVersionOverride: new Version(1, 14, 11),
                localSrssDirOverride: tempDir);

            await validator.Success.Should().BeTrue().Because(string.Join("; ", validator.Errors));

            var result = new CoreConfigSingboxService(ctx).GenerateClientConfigContent();
            await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
            var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

            var tun = cfg.inbounds.Single(i => i.type == "tun");
            await tun.route_exclude_address_set!.SequenceEqual(["lan-only-ipset", "geoip-shared-lan", "tun-inline-ipset", "tun-local-src-ipset"]).Should().BeTrue();
            await cfg.route.rule_set!.Count(rs => rs.tag == "lan-only-ipset").Should().BeEqualTo(1);
            await cfg.route.rule_set!.Count(rs => rs.tag == "tun-inline-ipset").Should().BeEqualTo(1);
            await cfg.route.rule_set!.Count(rs => rs.tag == "geoip-shared-lan").Should().BeEqualTo(1);
            var resolvedLocalSrc = cfg.route.rule_set!.Single(rs => rs.tag == "tun-local-src-ipset");
            var resolvedLocalSrs = cfg.route.rule_set!.Single(rs => rs.tag == "lan-only-ipset");
            await Path.IsPathRooted(resolvedLocalSrc.path!).Should().BeTrue();
            await resolvedLocalSrc.path!.Should().BeEqualTo(Path.GetFullPath(localSourceRuleset));
            await resolvedLocalSrs.path!.Should().BeEqualTo(Path.GetFullPath(localSrsFile));
            await (cfg.http_clients is null).Should().BeTrue();

            // Deleting a verified local exclude rule-set file must fail cleanly rather than silently degrading to remote download
            File.Delete(resolvedLocalSrs.path!);
            var afterDeleteResult = new CoreConfigSingboxService(ctx).GenerateClientConfigContent();
            await afterDeleteResult.Success.Should().BeFalse();
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Test]
    [Arguments("unknown-unverified-ipset")]
    [Arguments("geosite-cn")]
    [Arguments("/tmp/custom.srs")]
    [Arguments("192.168.1.0/24")]
    public async Task ValidateAndBuildSnapshot_InvalidRouteExcludeAddressSet_ShouldFailValidation(string invalidTag)
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"v2rayn-tun-rs-bad-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            config.TunModeItem.EnableTun = true;
            config.TunModeItem.AutoRoute = true;
            config.TunModeItem.AutoRedirect = true;
            config.TunModeItem.RouteExcludeAddressSet = [invalidTag];

            var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
            var baseCtx = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
            {
                IsLinux = true,
                IsWindows = false,
                IsTunEnabled = true,
            };
            var validator = NodeValidatorResult.Empty();
            var ctx = LinuxTunValidator.ValidateAndBuildSnapshot(
                baseCtx,
                validator,
                hasIndependentPreCore: false,
                singboxVersionOverride: new Version(1, 14, 11),
                localSrssDirOverride: tempDir);

            await validator.Success.Should().BeFalse();
            await ctx.LinuxTunOptions.Should().BeNull();
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Test]
    public async Task GenerateClientConfigContent_LinuxPreMatchBypass_ShouldEnforceOrderingModeScopeDns53AndUdp443Safety()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        config.TunModeItem.AutoRoute = true;
        config.TunModeItem.AutoRedirect = true;
        config.TunModeItem.IcmpRouting = "direct";
        config.TunModeItem.EnableIPv6Address = true;
        config.TunModeItem.PreMatchBypassRules =
        [
            new TunPreMatchBypassItem
            {
                Enabled = true,
                Network = ["udp"],
                SourceIpCidr = ["192.168.1.50/32"],
                IpCidr = ["192.0.2.0/24", "2001:db8:123::/48"],
                Port = [30000],
                DirectFallback = false,
            },
            new TunPreMatchBypassItem
            {
                Enabled = true,
                Network = ["tcp", "udp"],
                IpCidr = ["198.51.100.10/32"],
                PortRange = ["27000-27010"],
                DirectFallback = true,
            },
        ];
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var routingItem = new RoutingItem
        {
            Id = "r-prematch",
            Remarks = "prematch-priority",
            RuleSet = JsonUtils.Serialize(new List<RulesItem>
            {
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "阻断udp443",
                    OutboundTag = Global.BlockTag,
                    Network = "udp",
                    Port = "443",
                },
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "强制代理Google",
                    OutboundTag = Global.ProxyTag,
                    Domain = ["geosite:google"],
                },
            }),
            DomainStrategy = Global.AsIs,
            DomainStrategy4Singbox = string.Empty,
        };

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var baseCtx = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsLinux = true,
            IsWindows = false,
            IsTunEnabled = true,
            RoutingItem = routingItem,
        };
        var validator = NodeValidatorResult.Empty();
        var ctx = LinuxTunValidator.ValidateAndBuildSnapshot(
            baseCtx,
            validator,
            hasIndependentPreCore: false,
            singboxVersionOverride: new Version(1, 14, 11));

        await validator.Success.Should().BeTrue().Because(string.Join("; ", validator.Errors));

        var result = new CoreConfigSingboxService(ctx).GenerateClientConfigContent();
        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        var rules = cfg.route.rules;

        var antiLoopIdx = rules.FindIndex(r => r.action == "reject" && r.method == "drop" && r.ip_cidr?.Count > 0);
        var icmpIdx = rules.FindIndex(r => r.network != null && r.network.Contains("icmp"));
        var firstBypassIdx = rules.FindIndex(r => r.action == "bypass");
        var secondBypassIdx = rules.FindLastIndex(r => r.action == "bypass");
        var sniffIdx = rules.FindIndex(r => r.action == "sniff");
        var dnsHijackIdx = rules.FindIndex(r => r.action == "hijack-dns" && r.process_path == null);
        var directModeIdx = rules.FindIndex(r => r.clash_mode == nameof(ERuleMode.Direct));
        var globalModeIdx = rules.FindIndex(r => r.clash_mode == nameof(ERuleMode.Global));
        var udp443RejectIdx = rules.FindIndex(r =>
            r.action == "reject"
            && r.network != null && r.network.Contains("udp")
            && r.port != null && r.port.Contains(443));

        await (antiLoopIdx >= 0 && icmpIdx > antiLoopIdx).Should().BeTrue();
        await (firstBypassIdx > icmpIdx).Should().BeTrue();
        await (secondBypassIdx > firstBypassIdx).Should().BeTrue();
        await (dnsHijackIdx > secondBypassIdx).Should().BeTrue();
        await (sniffIdx > secondBypassIdx).Should().BeTrue();
        await (directModeIdx > dnsHijackIdx && globalModeIdx > directModeIdx).Should().BeTrue();
        await (udp443RejectIdx > globalModeIdx).Should().BeTrue();

        var r1 = rules[firstBypassIdx];
        await r1.inbound!.SequenceEqual(["tun"]).Should().BeTrue();
        await r1.clash_mode.Should().BeEqualTo(nameof(ERuleMode.Rule));
        await r1.outbound.Should().BeNull();
        await r1.source_ip_cidr!.SequenceEqual(["192.168.1.50/32"]).Should().BeTrue();
        await r1.ip_cidr!.SequenceEqual(["192.0.2.0/24", "2001:db8:123::/48"]).Should().BeTrue();
        await r1.port!.SequenceEqual([30000]).Should().BeTrue();

        var r2 = rules[secondBypassIdx];
        await r2.inbound!.SequenceEqual(["tun"]).Should().BeTrue();
        await r2.clash_mode.Should().BeEqualTo(nameof(ERuleMode.Rule));
        await r2.outbound.Should().BeEqualTo(Global.DirectTag);
        await r2.port_range!.SequenceEqual(["27000:27010"]).Should().BeTrue();

        // Port 53 in pre-match bypass must be rejected when DNS hijack is active
        var dns53Cfg = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        dns53Cfg.TunModeItem.EnableTun = true;
        dns53Cfg.TunModeItem.AutoRoute = true;
        dns53Cfg.TunModeItem.AutoRedirect = true;
        dns53Cfg.TunModeItem.PreMatchBypassRules =
        [
            new TunPreMatchBypassItem
            {
                Enabled = true,
                Network = ["udp"],
                IpCidr = ["192.0.2.0/24"],
                Port = [53],
            }
        ];
        var dns53Validator = NodeValidatorResult.Empty();
        _ = LinuxTunValidator.ValidateAndBuildSnapshot(baseCtx with { AppConfig = dns53Cfg }, dns53Validator, hasIndependentPreCore: false);
        await dns53Validator.Success.Should().BeFalse();

        // UDP 443 in pre-match bypass emits shadow warning when routing blocks UDP 443
        var udp443Cfg = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        udp443Cfg.TunModeItem.EnableTun = true;
        udp443Cfg.TunModeItem.AutoRoute = true;
        udp443Cfg.TunModeItem.AutoRedirect = true;
        udp443Cfg.TunModeItem.PreMatchBypassRules =
        [
            new TunPreMatchBypassItem
            {
                Enabled = true,
                Network = ["udp"],
                IpCidr = ["192.0.2.0/24"],
                Port = [443],
            }
        ];
        var udp443Validator = NodeValidatorResult.Empty();
        _ = LinuxTunValidator.ValidateAndBuildSnapshot(baseCtx with { AppConfig = udp443Cfg }, udp443Validator, hasIndependentPreCore: false);
        await udp443Validator.Success.Should().BeTrue();
        await udp443Validator.Warnings.Should().NotBeEmpty();
    }

    [Test]
    public async Task ValidateRouteExcludeAddressSet_ShouldRejectCorruptedSrsAndNonPureIpConditions()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"v2rayn-tun-whitelist-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            // 1. Corrupted 2-byte .srs must be rejected
            var corruptedSrs = Path.Combine(tempDir, "corrupted-ip.srs");
            await File.WriteAllBytesAsync(corruptedSrs, [0x01, 0x02]);
            var okCorrupt = LinuxTunValidator.TryValidateRouteExcludeAddressSets(
                ["corrupted-ip"],
                routingItem: null,
                localSrssDirOverride: tempDir,
                out _,
                out _);
            await okCorrupt.Should().BeFalse();

            // 2. Rules with port, source_ip_cidr, invert, domain, logical nested rules, or unknown fields must ALL be rejected
            string[] disallowedRuleJsons =
            [
                """[{"ip_cidr":["198.51.100.0/24"],"port":[27000]}]""",
                """[{"ip_cidr":["198.51.100.0/24"],"source_ip_cidr":["192.168.1.50/32"]}]""",
                """[{"ip_cidr":["198.51.100.0/24"],"invert":true}]""",
                """[{"domain_suffix":["example.com"]}]""",
                """[{"type":"logical","mode":"and","rules":[{"ip_cidr":["198.51.100.0/24"]},{"domain":["example.com"]}]}]""",
                """[{"ip_cidr":["198.51.100.0/24"],"unknown_field":123}]""",
                """[{"ip_cidr":["198.51.100"]}]""",
            ];

            foreach (var badRules in disallowedRuleJsons)
            {
                var node = JsonNode.Parse(badRules);
                var valid = LinuxTunValidator.ValidatePureIpRulesJsonArray(node, out _, out _);
                await valid.Should().BeFalse().Because($"should reject non-pure-IP rule-set: {badRules}");
            }

            // 3. Single string ip_cidr (as produced by 'sing-box rule-set decompile' for single-CIDR sets) and string array must pass
            var singleCidrJson = JsonNode.Parse("""[{"type":"default","ip_cidr":"198.51.100.0/24"}]""");
            await LinuxTunValidator.ValidatePureIpRulesJsonArray(singleCidrJson, out var parsedSingle, out var singleReason)
                .Should().BeTrue().Because(singleReason);
            await parsedSingle[0].ip_cidr!.SequenceEqual(["198.51.100.0/24"]).Should().BeTrue();
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Test]
    [Arguments("udp|198.51.100.0/24|27000-27100|src=")]
    [Arguments("udp|198.51.100.0/24|27000|src=192.168.1.50/32|src=192.168.1.51/32")]
    [Arguments("udp|198.51.100.0/24|27000|src=2001:db8::1/128")]
    [Arguments("udp|2001:db8::/32|27000|src=192.168.1.50/32")]
    [Arguments("udp|198.51.100.0/24junk|27000")]
    [Arguments("udp|198.51.100.1/024|27000")]
    [Arguments("udp|198.51.100.1/255.255.255.0|27000")]
    [Arguments("udp|198.51.100|27000")]
    [Arguments("udp|0.0.0.0/0|27000")]
    [Arguments("udp|::/0|27000")]
    [Arguments("udp|198.51.100.0/24|27000|")]
    public async Task TryParsePreMatchBypassText_InvalidSourceOrMalformedCidr_ShouldFail(string badLine)
    {
        var ok = LinuxTunValidator.TryParsePreMatchBypassText(badLine, out var parsed, out _);
        await ok.Should().BeFalse().Because($"expected rejection for: {badLine}");
        await (parsed is null).Should().BeTrue();
    }

    [Test]
    public async Task ValidateRouteExcludeAddressSet_MalformedCustomRulesetJsonTypesAndPaths_ShouldReturnValidationFailureWithoutThrowing()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"v2rayn-tun-malformed-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var customRulesetFile = Path.Combine(tempDir, "bad-custom-rulesets.json");
            string[] malformedPayloads =
            [
                """[{"tag":123,"type":"inline","rules":[{"ip_cidr":["198.51.100.0/24"]}]}]""",
                """[{"tag":"bad-type","type":123,"rules":[{"ip_cidr":["198.51.100.0/24"]}]}]""",
                """[{"tag":"bad-path","type":"local","format":"source","path":["/tmp/a.json"]}]""",
                """[{"tag":"bad-fmt","type":"local","format":true,"path":"/tmp/a.json"}]""",
                """[{"tag":"dup-prop","tag":"dup-prop-2","type":"inline","rules":[{"ip_cidr":["198.51.100.0/24"]}]}]""",
                """[{"tag":"dup-tag","type":"inline","rules":[{"ip_cidr":["198.51.100.0/24"]}]},{"tag":"dup-tag","type":"inline","rules":[{"ip_cidr":["203.0.113.0/24"]}]}]""",
                """[{"tag":"null-path","type":"local","format":"source","path":"/tmp/a\u0000b.json"}]""",
                """[{"tag":"dup-rule-prop","type":"inline","rules":[{"ip_cidr":["198.51.100.0/24"],"ip_cidr":["203.0.113.0/24"]}]}]""",
            ];

            string[] tagsToCheck = ["any-tag", "bad-type", "bad-path", "bad-fmt", "dup-prop", "dup-tag", "null-path", "dup-rule-prop"];

            for (var i = 0; i < malformedPayloads.Length; i++)
            {
                await File.WriteAllTextAsync(customRulesetFile, malformedPayloads[i]);
                var routingItem = new RoutingItem
                {
                    Id = $"r-bad-{i}",
                    Remarks = "bad-json",
                    CustomRulesetPath4Singbox = customRulesetFile,
                };

                var ok = LinuxTunValidator.TryValidateRouteExcludeAddressSets(
                    [tagsToCheck[i]],
                    routingItem,
                    localSrssDirOverride: tempDir,
                    out _,
                    out var error);
                await ok.Should().BeFalse().Because($"payload #{i} should fail cleanly without throwing");
                await string.IsNullOrWhiteSpace(error).Should().BeFalse();
            }
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Test]
    public async Task GenerateClientConfigContent_AutoBypassDirectRules_ShouldConvertEligibleIpDomainAndRulesetDirectRulesInPlaceAndConfigureReverseMapping()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"v2rayn-autobypass-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var customRulesetFile = Path.Combine(tempDir, "custom-autobypass-rulesets.json");
            await File.WriteAllTextAsync(customRulesetFile, """
                [
                  {
                    "tag": "geosite-custom-pureip",
                    "type": "inline",
                    "rules": [
                      { "ip_cidr": ["198.51.100.128/25"] }
                    ]
                  },
                  {
                    "tag": "geoip-custom-with-domain",
                    "type": "inline",
                    "rules": [
                      { "domain_suffix": ["example.com"] }
                    ]
                  }
                ]
                """);

            var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            await config.TunModeItem.AutoBypassDirectRules.Should().BeTrue(); // Enabled by default
            await config.TunModeItem.EnableTunDnsReverseMapping.Should().BeFalse(); // Disabled by default (opt-in)
            config.TunModeItem.EnableTun = true;
            config.TunModeItem.AutoRoute = true;
            config.TunModeItem.AutoRedirect = true;
            config.TunModeItem.EnableTunDnsReverseMapping = true;
            config.TunModeItem.IcmpRouting = "direct";
            CoreConfigTestFactory.BindAppManagerConfig(config);

            var routingItem = new RoutingItem
            {
                Id = "r-auto-bypass",
                Remarks = "auto-bypass",
                CustomRulesetPath4Singbox = customRulesetFile,
                DomainStrategy = Global.IPIfNonMatch,
                DomainStrategy4Singbox = string.Empty,
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        Remarks = "private-lan-ip",
                        OutboundTag = Global.DirectTag,
                        Ip = ["geoip:private"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        Remarks = "game-subnet-no-manual-ports",
                        OutboundTag = Global.DirectTag,
                        Ip = ["198.51.100.0/25"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        Remarks = "dns-53-direct-must-skip",
                        OutboundTag = Global.DirectTag,
                        Ip = ["1.1.1.1/32"],
                        Port = "53",
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        Remarks = "google-domain-proxy",
                        OutboundTag = Global.ProxyTag,
                        Domain = ["geosite:google"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        Remarks = "cn-ip-ruleset-after-google",
                        OutboundTag = Global.DirectTag,
                        Ip = ["geoip:cn"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        Remarks = "custom-pureip-ruleset",
                        OutboundTag = Global.DirectTag,
                        Domain = ["geosite:custom-pureip"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        Remarks = "custom-mixed-domain-ruleset",
                        OutboundTag = Global.DirectTag,
                        Ip = ["geoip:custom-with-domain"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        Remarks = "cn-domain-ruleset",
                        OutboundTag = Global.DirectTag,
                        Domain = ["geosite:cn"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        Remarks = "direct-domain-suffix",
                        OutboundTag = Global.DirectTag,
                        Domain = ["domain:bilibili.com"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        Remarks = "process-rule-must-skip",
                        OutboundTag = Global.DirectTag,
                        Ip = ["203.0.113.9/32"],
                        Process = ["curl"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        Remarks = "wildcard-cidr-must-skip",
                        OutboundTag = Global.DirectTag,
                        Ip = ["0.0.0.0/0"],
                    },
                }),
            };

            var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-ab", "ab");
            var baseCtx = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
            {
                IsLinux = true,
                IsWindows = false,
                IsTunEnabled = true,
                RoutingItem = routingItem,
                ProtectCoreTypeList = [ECoreType.sing_box],
            };
            var validator = NodeValidatorResult.Empty();
            var ctx = LinuxTunValidator.ValidateAndBuildSnapshot(
                baseCtx,
                validator,
                hasIndependentPreCore: false,
                singboxVersionOverride: new Version(1, 14, 12),
                localSrssDirOverride: tempDir);
            await validator.Success.Should().BeTrue().Because(string.Join("; ", validator.Errors));

            var gen = new CoreConfigSingboxService(ctx).GenerateClientConfigContent();
            await gen.Success.Should().BeTrue().Because(gen.Msg);
            var cfg = JsonUtils.Deserialize<SingboxConfig>(gen.Data!.ToString())!;
            var rules = cfg.route.rules;

            // DNS reverse_mapping + conditional sniff so TCP SYN packets with known DNS reverse mapping continue PreMatch
            await cfg.dns!.reverse_mapping.Should().BeEqualTo(true);

            var sniffIdx = rules.FindIndex(r => r.action == "sniff");
            var resolveIdx = rules.FindLastIndex(r => r.action == "resolve");
            await (sniffIdx > 0 && resolveIdx > sniffIdx).Should().BeTrue();
            await rules[sniffIdx].type.Should().BeEqualTo("logical");
            await rules[sniffIdx].mode.Should().BeEqualTo("and");
            await rules[sniffIdx].invert.Should().BeEqualTo(true);
            await rules[sniffIdx].rules.Should().NotBeNull();
            await rules[sniffIdx].rules!.Count.Should().BeEqualTo(2);
            await rules[sniffIdx].rules![0].inbound!.SequenceEqual(["tun"]).Should().BeTrue();
            await rules[sniffIdx].rules![0].network.Should().BeNull();
            await rules[sniffIdx].rules![0].domain_regex!.SequenceEqual(["."]).Should().BeTrue();
            await rules[sniffIdx].rules![1].rule_set!.SequenceEqual(["geoip-cn"]).Should().BeTrue();

            // 1. Pre-sniff hoisted direct rules (private LAN + game subnet) -> action=bypass + outbound=direct fallback
            var preSniffPrivate = rules.Take(sniffIdx).Single(r => r.ip_is_private == true);
            await preSniffPrivate.action.Should().BeEqualTo("bypass");
            await preSniffPrivate.outbound.Should().BeEqualTo(Global.DirectTag);

            var preSniffGame = rules.Take(sniffIdx).Single(r => r.ip_cidr?.Contains("198.51.100.0/25") == true);
            await preSniffGame.action.Should().BeEqualTo("bypass");
            await preSniffGame.outbound.Should().BeEqualTo(Global.DirectTag);

            // 2. Main routing table order preserved: geoip-cn, geosite-cn, explicit domains, and custom rulesets stay AFTER geosite-google and convert to action=bypass + outbound=direct
            var mainRules = rules.Skip(sniffIdx + 1).Take(resolveIdx - sniffIdx - 1).ToList();
            var googleIdx = mainRules.FindIndex(r => r.rule_set?.Contains("geosite-google") == true);
            var cnIpIdx = mainRules.FindIndex(r => r.rule_set?.Contains("geoip-cn") == true);
            var cnDomainIdx = mainRules.FindIndex(r => r.rule_set?.Contains("geosite-cn") == true);
            await (googleIdx >= 0 && cnIpIdx > googleIdx && cnDomainIdx > cnIpIdx).Should().BeTrue();
            await mainRules[googleIdx].action.Should().BeNull();
            await mainRules[cnIpIdx].action.Should().BeEqualTo("bypass");
            await mainRules[cnIpIdx].outbound.Should().BeEqualTo(Global.DirectTag);

            var customPureIpRule = mainRules.Single(r => r.rule_set?.Contains("geosite-custom-pureip") == true);
            await customPureIpRule.action.Should().BeEqualTo("bypass");
            await customPureIpRule.outbound.Should().BeEqualTo(Global.DirectTag);

            var customMixedRule = mainRules.Single(r => r.rule_set?.Contains("geoip-custom-with-domain") == true);
            await customMixedRule.action.Should().BeEqualTo("bypass");
            await customMixedRule.outbound.Should().BeEqualTo(Global.DirectTag);

            var cnDomainRule = mainRules[cnDomainIdx];
            await cnDomainRule.action.Should().BeEqualTo("bypass");
            await cnDomainRule.outbound.Should().BeEqualTo(Global.DirectTag);

            var directDomainSuffixRule = mainRules.Single(r => r.domain_suffix?.Contains("bilibili.com") == true);
            await directDomainSuffixRule.action.Should().BeEqualTo("bypass");
            await directDomainSuffixRule.outbound.Should().BeEqualTo(Global.DirectTag);

            // 3. Skipped rules: DNS port 53, process/core protection, wildcard CIDR, ICMP, Clash Direct mode, post-resolve rules
            var dns53Direct = mainRules.Single(r => r.ip_cidr?.Contains("1.1.1.1/32") == true);
            await dns53Direct.action.Should().BeNull();
            await dns53Direct.outbound.Should().BeEqualTo(Global.DirectTag);

            var processRule = mainRules.Single(r =>
                r.ip_cidr?.Contains("203.0.113.9/32") == true
                && r.process_name?.Contains(Utils.GetExeName("curl")) == true);
            await processRule.action.Should().BeNull();
            await processRule.outbound.Should().BeEqualTo(Global.DirectTag);

            var wildcardRule = mainRules.Single(r => r.ip_cidr?.Contains("0.0.0.0/0") == true);
            await wildcardRule.action.Should().BeNull();
            await wildcardRule.outbound.Should().BeEqualTo(Global.DirectTag);

            var icmpRule = rules.Single(r => r.network?.Contains("icmp") == true);
            await icmpRule.action.Should().BeNull();
            await icmpRule.outbound.Should().BeEqualTo(Global.DirectTag);

            var clashDirectModeRule = rules.Single(r => r.clash_mode == nameof(ERuleMode.Direct));
            await clashDirectModeRule.action.Should().BeNull();
            await clashDirectModeRule.outbound.Should().BeEqualTo(Global.DirectTag);

            // Post-resolve IPIfNonMatch rules must remain plain outbound=direct
            var postResolveRules = rules.Skip(resolveIdx + 1).ToList();
            await postResolveRules.Should().NotBeEmpty();
            await postResolveRules.All(r => r.action != "bypass").Should().BeTrue();
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Test]
    public async Task GenerateClientConfigContent_AutoBypassAndReverseMapping_ShouldRespectTogglesUnknownVersionAndProtocolSniffFallback()
    {
        var routingItem = new RoutingItem
        {
            Id = "r-ab-guards",
            Remarks = "ab-guards",
            DomainStrategy = Global.AsIs,
            DomainStrategy4Singbox = string.Empty,
            RuleSet = JsonUtils.Serialize(new List<RulesItem>
            {
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "private-ip",
                    OutboundTag = Global.DirectTag,
                    Ip = ["geoip:private"],
                },
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "cn-domain",
                    OutboundTag = Global.DirectTag,
                    Domain = ["geosite:cn"],
                },
            }),
        };

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-guard", "guard");

        // 1. AutoBypassDirectRules = false (with default EnableTunDnsReverseMapping = false) -> no bypass conversion, unconditional sniff
        var cfgOff = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        cfgOff.TunModeItem.EnableTun = true;
        cfgOff.TunModeItem.AutoRoute = true;
        cfgOff.TunModeItem.AutoRedirect = true;
        cfgOff.TunModeItem.AutoBypassDirectRules = false;
        CoreConfigTestFactory.BindAppManagerConfig(cfgOff);

        var ctxOff = LinuxTunValidator.ValidateAndBuildSnapshot(
            CoreConfigTestFactory.CreateContext(cfgOff, node, ECoreType.sing_box) with
            {
                IsLinux = true,
                IsWindows = false,
                IsTunEnabled = true,
                RoutingItem = routingItem,
            },
            NodeValidatorResult.Empty(),
            hasIndependentPreCore: false,
            singboxVersionOverride: new Version(1, 14, 12));
        var sboxOff = JsonUtils.Deserialize<SingboxConfig>(new CoreConfigSingboxService(ctxOff).GenerateClientConfigContent().Data!.ToString())!;
        await sboxOff.route.rules.Any(r => r.action == "bypass").Should().BeFalse();
        await sboxOff.dns!.reverse_mapping.Should().BeNull();

        // 2. Unknown sing-box version (SemanticVersion.Zero) -> safely skips optional bypass and reverse_mapping optimizations even when requested
        var cfgUnknownVer = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        cfgUnknownVer.TunModeItem.EnableTun = true;
        cfgUnknownVer.TunModeItem.AutoRoute = true;
        cfgUnknownVer.TunModeItem.AutoRedirect = true;
        cfgUnknownVer.TunModeItem.EnableTunDnsReverseMapping = true;
        CoreConfigTestFactory.BindAppManagerConfig(cfgUnknownVer);

        var ctxUnknownVer = LinuxTunValidator.ValidateAndBuildSnapshot(
            CoreConfigTestFactory.CreateContext(cfgUnknownVer, node, ECoreType.sing_box) with
            {
                IsLinux = true,
                IsWindows = false,
                IsTunEnabled = true,
                RoutingItem = routingItem,
                CoreVersion = new SemanticVersion(0, 0, 0),
            },
            NodeValidatorResult.Empty(),
            hasIndependentPreCore: false,
            singboxVersionOverride: new Version(0, 0, 0));
        var sboxUnknownVer = JsonUtils.Deserialize<SingboxConfig>(new CoreConfigSingboxService(ctxUnknownVer).GenerateClientConfigContent().Data!.ToString())!;
        await sboxUnknownVer.route.rules.Any(r => r.action == "bypass").Should().BeFalse();
        await sboxUnknownVer.dns!.reverse_mapping.Should().BeNull();
        var unknownSniff = sboxUnknownVer.route.rules.Single(r => r.action == "sniff");
        await unknownSniff.domain_regex.Should().BeNull();
        await unknownSniff.invert.Should().BeNull();

        // 3. EnableTunDnsReverseMapping = false -> dns.reverse_mapping is null and sniff remains unconditional
        var cfgNoRev = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        cfgNoRev.TunModeItem.EnableTun = true;
        cfgNoRev.TunModeItem.AutoRoute = true;
        cfgNoRev.TunModeItem.AutoRedirect = true;
        cfgNoRev.TunModeItem.EnableTunDnsReverseMapping = false;
        CoreConfigTestFactory.BindAppManagerConfig(cfgNoRev);

        var ctxNoRev = LinuxTunValidator.ValidateAndBuildSnapshot(
            CoreConfigTestFactory.CreateContext(cfgNoRev, node, ECoreType.sing_box) with
            {
                IsLinux = true,
                IsWindows = false,
                IsTunEnabled = true,
                RoutingItem = routingItem,
            },
            NodeValidatorResult.Empty(),
            hasIndependentPreCore: false,
            singboxVersionOverride: new Version(1, 14, 12));
        var sboxNoRev = JsonUtils.Deserialize<SingboxConfig>(new CoreConfigSingboxService(ctxNoRev).GenerateClientConfigContent().Data!.ToString())!;
        await sboxNoRev.dns!.reverse_mapping.Should().BeNull();
        var noRevSniff = sboxNoRev.route.rules.Single(r => r.action == "sniff");
        await noRevSniff.domain_regex.Should().BeNull();
        await noRevSniff.invert.Should().BeNull();

        // 4. User routing rule matches L7 protocol (e.g. bittorrent) -> keep reverse_mapping=true, but keep sniff unconditional so protocol sniffing is never bypassed
        var protocolRoutingItem = new RoutingItem
        {
            Id = "r-ab-proto",
            Remarks = "ab-proto",
            DomainStrategy = Global.AsIs,
            DomainStrategy4Singbox = string.Empty,
            RuleSet = JsonUtils.Serialize(new List<RulesItem>
            {
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "block-bt",
                    OutboundTag = Global.BlockTag,
                    Protocol = ["bittorrent"],
                },
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "cn-domain",
                    OutboundTag = Global.DirectTag,
                    Domain = ["geosite:cn"],
                },
            }),
        };

        var cfgProto = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        cfgProto.TunModeItem.EnableTun = true;
        cfgProto.TunModeItem.AutoRoute = true;
        cfgProto.TunModeItem.AutoRedirect = true;
        cfgProto.TunModeItem.EnableTunDnsReverseMapping = true;
        CoreConfigTestFactory.BindAppManagerConfig(cfgProto);

        var ctxProto = LinuxTunValidator.ValidateAndBuildSnapshot(
            CoreConfigTestFactory.CreateContext(cfgProto, node, ECoreType.sing_box) with
            {
                IsLinux = true,
                IsWindows = false,
                IsTunEnabled = true,
                RoutingItem = protocolRoutingItem,
            },
            NodeValidatorResult.Empty(),
            hasIndependentPreCore: false,
            singboxVersionOverride: new Version(1, 14, 12));
        var sboxProto = JsonUtils.Deserialize<SingboxConfig>(new CoreConfigSingboxService(ctxProto).GenerateClientConfigContent().Data!.ToString())!;
        await sboxProto.dns!.reverse_mapping.Should().BeEqualTo(true);
        var protoSniff = sboxProto.route.rules.Single(r => r.action == "sniff");
        await protoSniff.domain_regex.Should().BeNull();
        await protoSniff.invert.Should().BeNull();
    }

    [Test]
    public async Task GenerateClientConfigContent_LinuxAutoRedirectSingleCore_ShouldOmitAutoProcessPathRulesAndPreserveFallbackAndUserProcessRules()
    {
        var stubExePath = Utils.GetBinPath(Utils.GetExeName("sing-box-client"), nameof(ECoreType.sing_box));
        var stubDir = Path.GetDirectoryName(stubExePath)!;
        Directory.CreateDirectory(stubDir);
        var createdStub = !File.Exists(stubExePath);
        if (createdStub)
        {
            await File.WriteAllBytesAsync(stubExePath, [0x7F, 0x45]);
        }

        try
        {
            var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-proc", "proc");
            var routingWithNoUserProcess = new RoutingItem
            {
                Id = "r-no-proc",
                Remarks = "no-proc",
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Ip = ["geoip:cn"],
                    },
                }),
            };

            // 1. Linux + single-core sing-box + TUN + auto_route + auto_redirect -> omit automatic process_path rules completely
            var cfgLinuxAr = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            cfgLinuxAr.TunModeItem.EnableTun = true;
            cfgLinuxAr.TunModeItem.AutoRoute = true;
            cfgLinuxAr.TunModeItem.AutoRedirect = true;
            CoreConfigTestFactory.BindAppManagerConfig(cfgLinuxAr);

            var ctxLinuxAr = LinuxTunValidator.ValidateAndBuildSnapshot(
                CoreConfigTestFactory.CreateContext(cfgLinuxAr, node, ECoreType.sing_box) with
                {
                    IsLinux = true,
                    IsWindows = false,
                    IsTunEnabled = true,
                    RoutingItem = routingWithNoUserProcess,
                    ProtectCoreTypeList = [ECoreType.Xray, ECoreType.sing_box],
                },
                NodeValidatorResult.Empty(),
                hasIndependentPreCore: false,
                singboxVersionOverride: new Version(1, 14, 13));

            var sboxLinuxAr = JsonUtils.Deserialize<SingboxConfig>(new CoreConfigSingboxService(ctxLinuxAr).GenerateClientConfigContent().Data!.ToString())!;
            await sboxLinuxAr.route.auto_detect_interface.Should().BeEqualTo(true);
            await sboxLinuxAr.route.rules.Any(r => r.process_path is { Count: > 0 } || r.process_name is { Count: > 0 }).Should().BeFalse();
            await sboxLinuxAr.route.rules.Any(r => r.action == "reject" && r.method == "drop" && r.ip_cidr is { Count: > 0 }).Should().BeTrue();
            await sboxLinuxAr.route.rules.Any(r => r.action == "hijack-dns" && r.port?.Contains(53) == true).Should().BeTrue();

            // 2. User-configured explicit process rule must still be preserved
            var routingWithUserProcess = new RoutingItem
            {
                Id = "r-user-proc",
                Remarks = "user-proc",
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Process = ["curl"],
                    },
                }),
            };
            var ctxUserProc = ctxLinuxAr with { RoutingItem = routingWithUserProcess };
            var sboxUserProc = JsonUtils.Deserialize<SingboxConfig>(new CoreConfigSingboxService(ctxUserProc).GenerateClientConfigContent().Data!.ToString())!;
            await sboxUserProc.route.rules.Any(r => r.process_name?.Contains(Utils.GetExeName("curl")) == true).Should().BeTrue();
            await sboxUserProc.route.rules.Any(r => r.process_path?.Contains(stubExePath) == true).Should().BeFalse();

            // 3. Independent pre-core (or non-auto_redirect) must keep automatic process_path protection rules
            var ctxPreCore = LinuxTunValidator.ValidateAndBuildSnapshot(
                CoreConfigTestFactory.CreateContext(cfgLinuxAr, node, ECoreType.sing_box) with
                {
                    IsLinux = true,
                    IsWindows = false,
                    IsTunEnabled = true,
                    RoutingItem = routingWithNoUserProcess,
                    ProtectCoreTypeList = [ECoreType.Xray, ECoreType.sing_box],
                },
                NodeValidatorResult.Empty(),
                hasIndependentPreCore: true,
                singboxVersionOverride: new Version(1, 14, 13));
            var sboxPreCore = JsonUtils.Deserialize<SingboxConfig>(new CoreConfigSingboxService(ctxPreCore).GenerateClientConfigContent().Data!.ToString())!;
            await sboxPreCore.route.rules.Count(r => r.process_path?.Contains(stubExePath) == true).Should().BeEqualTo(2);
        }
        finally
        {
            if (createdStub && File.Exists(stubExePath))
            {
                File.Delete(stubExePath);
            }
        }
    }

    [Test]
    public async Task GenerateClientConfigContent_QuicPolicies_ShouldHandleTemplatesClashModesOverlapAndPreserveTcpAndNon443Udp()
    {
        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-quic", "quic");

        // Verify default policy is direct_only and option helpers map 0/1/2 cleanly
        var freshCfg = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        await freshCfg.CoreBasicItem.QuicPolicy4Sbox.Should().BeEqualTo(Global.SingboxQuicPolicyDirectOnly);
        await LinuxAutoRedirectTexts.QuicPolicyToIndex(Global.SingboxQuicPolicyAllowAll).Should().BeEqualTo(0);
        await LinuxAutoRedirectTexts.QuicPolicyToIndex(Global.SingboxQuicPolicyDirectOnly).Should().BeEqualTo(1);
        await LinuxAutoRedirectTexts.QuicPolicyToIndex(Global.SingboxQuicPolicyRejectAll).Should().BeEqualTo(2);
        await LinuxAutoRedirectTexts.IndexToQuicPolicy(0).Should().BeEqualTo(Global.SingboxQuicPolicyAllowAll);
        await LinuxAutoRedirectTexts.IndexToQuicPolicy(1).Should().BeEqualTo(Global.SingboxQuicPolicyDirectOnly);
        await LinuxAutoRedirectTexts.IndexToQuicPolicy(2).Should().BeEqualTo(Global.SingboxQuicPolicyRejectAll);

        // Load real built-in Whitelist, Blacklist, and Global templates
        var rawWhite = EmbedUtils.GetEmbedText(Global.CustomRoutingFileName + "white");
        var rawBlack = EmbedUtils.GetEmbedText(Global.CustomRoutingFileName + "black");
        var rawGlobal = EmbedUtils.GetEmbedText(Global.CustomRoutingFileName + "global");

        var normWhite = RoutingRuleUtils.Normalize(JsonUtils.Deserialize<List<RulesItem>>(rawWhite));
        var normBlack = RoutingRuleUtils.Normalize(JsonUtils.Deserialize<List<RulesItem>>(rawBlack));
        var normGlobal = RoutingRuleUtils.Normalize(JsonUtils.Deserialize<List<RulesItem>>(rawGlobal));

        // Add a user-customized UDP 443 block rule with extra domain constraint to verify it is preserved,
        // while the built-in generic unconditional 阻断udp443 is eliminated without mutating RoutingItem.RuleSet.
        var whiteRulesWithUserBlock = normWhite.Rules.ToList();
        whiteRulesWithUserBlock.Add(new RulesItem
        {
            Enabled = true,
            RuleType = ERuleType.Routing,
            Remarks = "user-custom-udp443-block",
            OutboundTag = Global.BlockTag,
            Network = "udp",
            Port = "443",
            Domain = ["full:blocked-quic.example.com"],
        });
        var originalWhiteJson = JsonUtils.Serialize(whiteRulesWithUserBlock);

        SingboxConfig BuildForPolicy(string policy, string ruleSetJson, string? finalTag, bool linuxAutoRedirect = true)
        {
            var cfg = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            cfg.CoreBasicItem.QuicPolicy4Sbox = policy;
            cfg.TunModeItem.EnableTun = true;
            cfg.TunModeItem.AutoRoute = true;
            cfg.TunModeItem.AutoRedirect = linuxAutoRedirect;
            cfg.TunModeItem.AutoBypassDirectRules = true;
            cfg.TunModeItem.EnableTunDnsReverseMapping = true;
            cfg.TunModeItem.IcmpRouting = "direct";
            cfg.TunModeItem.PreMatchBypassRules =
            [
                new TunPreMatchBypassItem
                {
                    Enabled = true,
                    Network = ["udp"],
                    IpCidr = ["198.51.100.50/32"],
                    PortRange = ["400-500"],
                    DirectFallback = true,
                },
            ];
            cfg.SimpleDNSItem.FakeIP = true;
            cfg.SimpleDNSItem.GlobalFakeIp = false;
            CoreConfigTestFactory.BindAppManagerConfig(cfg);

            var routing = new RoutingItem
            {
                Id = $"r-{policy}",
                Remarks = policy,
                RuleSet = ruleSetJson,
                FinalOutboundTag = finalTag ?? string.Empty,
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            };

            var baseCtx = CoreConfigTestFactory.CreateContext(cfg, node, ECoreType.sing_box) with
            {
                IsLinux = true,
                IsWindows = false,
                IsTunEnabled = true,
                RoutingItem = routing,
            };
            var ctx = LinuxTunValidator.ValidateAndBuildSnapshot(
                baseCtx,
                NodeValidatorResult.Empty(),
                hasIndependentPreCore: false,
                singboxVersionOverride: new Version(1, 14, 13));

            var ret = new CoreConfigSingboxService(ctx).GenerateClientConfigContent();
            if (!ret.Success)
            {
                throw new InvalidOperationException(ret.Msg);
            }
            if (routing.RuleSet != ruleSetJson)
            {
                throw new InvalidOperationException("RoutingItem.RuleSet was mutated!");
            }
            return JsonUtils.Deserialize<SingboxConfig>(ret.Data!.ToString())!;
        }

        var whiteAllow = BuildForPolicy(Global.SingboxQuicPolicyAllowAll, originalWhiteJson, normWhite.FinalOutboundTag);
        var whiteDirectOnly = BuildForPolicy(Global.SingboxQuicPolicyDirectOnly, originalWhiteJson, normWhite.FinalOutboundTag);
        var whiteRejectAll = BuildForPolicy(Global.SingboxQuicPolicyRejectAll, originalWhiteJson, normWhite.FinalOutboundTag);

        var blackDirectOnly = BuildForPolicy(Global.SingboxQuicPolicyDirectOnly, JsonUtils.Serialize(normBlack.Rules), normBlack.FinalOutboundTag);
        var blackRawDirectOnly = BuildForPolicy(Global.SingboxQuicPolicyDirectOnly, rawBlack, null);
        var globalDirectOnly = BuildForPolicy(Global.SingboxQuicPolicyDirectOnly, JsonUtils.Serialize(normGlobal.Rules), normGlobal.FinalOutboundTag);

        // 1. User-customized block rule with domain constraint must be preserved in all 3 policies
        foreach (var c in new[] { whiteAllow, whiteDirectOnly, whiteRejectAll })
        {
            await c.route.rules.Any(r =>
                r.action == "reject"
                && r.network?.Contains("udp") == true
                && r.port?.Contains(443) == true
                && r.domain?.Contains("blocked-quic.example.com") == true).Should().BeTrue();

            // Google proxy rule must NEVER have its network mutated
            var googleProxyRules = c.route.rules.Where(r =>
                r.outbound == Global.ProxyTag
                && r.rule_set?.Contains("geosite-google") == true).ToList();
            await googleProxyRules.Should().NotBeEmpty();
            await googleProxyRules.All(r => r.network is null).Should().BeTrue();
        }

        // 2. allow_all: zero generic unconditional UDP 443 reject rules anywhere; both direct and proxy allow UDP 443
        await whiteAllow.route.rules.Any(IsFlatUnconditionalUdp443Reject).Should().BeFalse();
        await SimulateRoute(whiteAllow, new("udp", 443, Domain: "www.youtube.com", RuleSets: ["geosite-google"])).Decision.Should().BeEqualTo("proxy");
        await SimulateRoute(whiteAllow, new("udp", 443, Domain: "www.bilibili.com", RuleSets: ["geosite-cn", "geoip-cn"])).Decision.Should().BeEqualTo("bypass");
        await SimulateRoute(whiteAllow, new("udp", 443, Domain: "unlisted-overseas.example")).Decision.Should().BeEqualTo("proxy");
        await SimulateRoute(whiteAllow, new("udp", 443, Domain: "blocked-quic.example.com")).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(whiteAllow, new("udp", 443, ClashMode: "Global", Domain: "www.bilibili.com", RuleSets: ["geosite-cn"])).Decision.Should().BeEqualTo("proxy");
        await SimulateRoute(whiteAllow, new("udp", 443, ClashMode: "Direct", Domain: "www.youtube.com", RuleSets: ["geosite-google"])).Decision.Should().BeEqualTo("direct");

        // 3. direct_only on Whitelist & Global (final = proxy):
        //    - Built-in generic pre-sniff/main 阻断udp443 removed, only trailing fallback flat UDP 443 reject exists at end
        await whiteDirectOnly.route.rules.Count(IsFlatUnconditionalUdp443Reject).Should().BeEqualTo(1);
        await IsFlatUnconditionalUdp443Reject(whiteDirectOnly.route.rules.Last()).Should().BeTrue();
        await globalDirectOnly.route.rules.Count(IsFlatUnconditionalUdp443Reject).Should().BeEqualTo(1);
        await IsFlatUnconditionalUdp443Reject(globalDirectOnly.route.rules.Last()).Should().BeTrue();

        //    - Direct allows UDP 443; Proxy (explicit rule & final fallback) rejects UDP 443
        await SimulateRoute(whiteDirectOnly, new("udp", 443, Domain: "www.bilibili.com", RuleSets: ["geosite-cn", "geoip-cn"])).Decision.Should().BeEqualTo("bypass");
        await SimulateRoute(whiteDirectOnly, new("udp", 443, Ip: "192.168.1.10", IpIsPrivate: true)).Decision.Should().BeEqualTo("bypass");
        await SimulateRoute(whiteDirectOnly, new("udp", 443, Domain: "www.youtube.com", RuleSets: ["geosite-google"])).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(whiteDirectOnly, new("udp", 443, Domain: "unlisted-overseas.example")).Decision.Should().BeEqualTo("reject");

        //    - Overlapping domain in BOTH geosite-google and geosite-cn:
        //      In Whitelist (geosite-google precedes geosite-cn), paired reject rejects UDP 443 instead of leaking to geosite-cn -> direct, while TCP 443 still proxies!
        await SimulateRoute(whiteDirectOnly, new("udp", 443, Domain: "dl.google.com", RuleSets: ["geosite-google", "geosite-cn"])).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(whiteDirectOnly, new("tcp", 443, Domain: "dl.google.com", RuleSets: ["geosite-google", "geosite-cn"])).Decision.Should().BeEqualTo("proxy");

        //      Conversely, if user places geosite-cn -> direct BEFORE geosite-google -> proxy, overlapping domain takes direct (allows UDP 443)!
        var cnFirstRulesJson = JsonUtils.Serialize(new List<RulesItem>
        {
            new() { Enabled = true, RuleType = ERuleType.Routing, OutboundTag = Global.DirectTag, Domain = ["geosite:cn"] },
            new() { Enabled = true, RuleType = ERuleType.Routing, OutboundTag = Global.ProxyTag, Domain = ["geosite:google"] },
        });
        var cnFirstDirectOnly = BuildForPolicy(Global.SingboxQuicPolicyDirectOnly, cnFirstRulesJson, Global.ProxyTag);
        await SimulateRoute(cnFirstDirectOnly, new("udp", 443, Domain: "dl.google.com", RuleSets: ["geosite-google", "geosite-cn"])).Decision.Should().BeEqualTo("bypass");
        await SimulateRoute(cnFirstDirectOnly, new("udp", 443, Domain: "www.youtube.com", RuleSets: ["geosite-google"])).Decision.Should().BeEqualTo("reject");

        //    - Clash Modes under direct_only: Direct allows UDP 443, Global rejects UDP 443 (while proxying TCP 443 & UDP 3478)
        await SimulateRoute(whiteDirectOnly, new("udp", 443, ClashMode: "Direct", Domain: "www.youtube.com", RuleSets: ["geosite-google"])).Decision.Should().BeEqualTo("direct");
        await SimulateRoute(whiteDirectOnly, new("udp", 443, ClashMode: "Global", Domain: "www.bilibili.com", RuleSets: ["geosite-cn"])).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(whiteDirectOnly, new("tcp", 443, ClashMode: "Global", Domain: "www.bilibili.com", RuleSets: ["geosite-cn"])).Decision.Should().BeEqualTo("proxy");
        await SimulateRoute(whiteDirectOnly, new("udp", 3478, ClashMode: "Global", Domain: "stun.l.google.com", RuleSets: ["geosite-google"])).Decision.Should().BeEqualTo("proxy");

        // 4. direct_only on Blacklist (final = direct, both normalized and raw un-normalized):
        //    - NO trailing UDP 443 fallback reject appended; unlisted domains allow UDP 443 direct, explicit GFW/Google proxy rules reject UDP 443!
        await blackDirectOnly.route.rules.Any(IsFlatUnconditionalUdp443Reject).Should().BeFalse();
        await blackRawDirectOnly.route.rules.Any(IsFlatUnconditionalUdp443Reject).Should().BeFalse();
        await SimulateRoute(blackDirectOnly, new("udp", 443, Domain: "www.youtube.com", RuleSets: ["geosite-google"])).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(blackDirectOnly, new("tcp", 443, Domain: "www.youtube.com", RuleSets: ["geosite-google"])).Decision.Should().BeEqualTo("proxy");
        await SimulateRoute(blackDirectOnly, new("udp", 443, Domain: "unlisted-domestic.example")).Decision.Should().BeEqualTo("direct");
        await SimulateRoute(blackRawDirectOnly, new("udp", 443, Domain: "www.youtube.com", RuleSets: ["geosite-google"])).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(blackRawDirectOnly, new("udp", 443, Domain: "unlisted-domestic.example")).Decision.Should().BeEqualTo("direct");

        // 5. reject_all: covers early PreMatchBypassRules, hoisted AutoBypassDirectRules, and Clash Direct/Global/Rule,
        //    while keeping core anti-loop drop & ICMP protection ahead of it!
        var rejectAllRules = whiteRejectAll.route.rules;
        var antiLoopDropIdx = rejectAllRules.FindIndex(r => r.action == "reject" && r.method == "drop" && r.ip_cidr is { Count: > 0 });
        var icmpRuleIdx = rejectAllRules.FindIndex(r => r.network?.Contains("icmp") == true);
        var flatUdp443Idx = rejectAllRules.FindIndex(IsFlatUnconditionalUdp443Reject);
        var preMatchBypassIdx = rejectAllRules.FindIndex(r => r.action == "bypass" && r.ip_cidr?.Contains("198.51.100.50/32") == true);
        var clashDirectIdx = rejectAllRules.FindIndex(r => r.clash_mode == nameof(ERuleMode.Direct));
        var clashGlobalIdx = rejectAllRules.FindIndex(r => r.clash_mode == nameof(ERuleMode.Global));

        await (antiLoopDropIdx >= 0 && icmpRuleIdx > antiLoopDropIdx).Should().BeTrue();
        await (flatUdp443Idx > icmpRuleIdx).Should().BeTrue();
        await (flatUdp443Idx < preMatchBypassIdx && flatUdp443Idx < clashDirectIdx && flatUdp443Idx < clashGlobalIdx).Should().BeTrue();

        await SimulateRoute(whiteRejectAll, new("udp", 443, Ip: "198.51.100.50")).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(whiteRejectAll, new("udp", 443, Ip: "192.168.1.10", IpIsPrivate: true)).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(whiteRejectAll, new("udp", 443, ClashMode: "Direct", Domain: "www.bilibili.com", RuleSets: ["geosite-cn"])).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(whiteRejectAll, new("udp", 443, ClashMode: "Global", Domain: "www.youtube.com", RuleSets: ["geosite-google"])).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(whiteRejectAll, new("udp", 443, Domain: "www.bilibili.com", RuleSets: ["geosite-cn", "geoip-cn"])).Decision.Should().BeEqualTo("reject");

        // 6. Non-443 UDP (e.g. STUN 3478, game 27015, bypass 450) and TCP routing remain completely unaffected across all 3 policies!
        foreach (var c in new[] { whiteAllow, whiteDirectOnly, whiteRejectAll })
        {
            await SimulateRoute(c, new("udp", 3478, Domain: "stun.l.google.com", RuleSets: ["geosite-google"])).Decision.Should().BeEqualTo("proxy");
            await SimulateRoute(c, new("udp", 3478, Domain: "stun.qq.com", RuleSets: ["geosite-cn", "geoip-cn"])).Decision.Should().BeEqualTo("bypass");
            await SimulateRoute(c, new("udp", 450, Ip: "198.51.100.50")).Decision.Should().BeEqualTo("bypass");
            await SimulateRoute(c, new("tcp", 443, Domain: "www.youtube.com", RuleSets: ["geosite-google"])).Decision.Should().BeEqualTo("proxy");
            await SimulateRoute(c, new("tcp", 443, Domain: "www.bilibili.com", RuleSets: ["geosite-cn", "geoip-cn"])).Decision.Should().BeEqualTo("bypass");
            await SimulateRoute(c, new("tcp", 80, Domain: "unlisted-overseas.example")).Decision.Should().BeEqualTo("proxy");

            // 7. DNS must NEVER generate NXDOMAIN due to QUIC reject policy, while keeping Selective FakeIP Type 64/65 NOERROR intact
            await (c.dns?.rules ?? []).Any(r => r.rcode == "NXDOMAIN").Should().BeFalse();
            await (c.dns?.rules ?? []).Any(r =>
                r.action == "predefined"
                && r.rcode == "NOERROR"
                && r.query_type != null
                && r.query_type.SequenceEqual([64, 65])
                && r.rule_set?.Contains("geosite-google") == true).Should().BeTrue();
        }

        // Also verify core process protection (lstDirectExe) stays BEFORE reject_all when independent pre-core / non-auto_redirect is used
        var stubExePath = Utils.GetBinPath(Utils.GetExeName("sing-box-client"), nameof(ECoreType.sing_box));
        Directory.CreateDirectory(Path.GetDirectoryName(stubExePath)!);
        var createdStub = !File.Exists(stubExePath);
        if (createdStub)
        {
            await File.WriteAllBytesAsync(stubExePath, [0x7F, 0x45]);
        }
        try
        {
            var cfgNonAr = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            cfgNonAr.CoreBasicItem.QuicPolicy4Sbox = Global.SingboxQuicPolicyRejectAll;
            cfgNonAr.TunModeItem.EnableTun = true;
            cfgNonAr.TunModeItem.AutoRoute = true;
            cfgNonAr.TunModeItem.AutoRedirect = false;
            CoreConfigTestFactory.BindAppManagerConfig(cfgNonAr);

            var ctxNonAr = CoreConfigTestFactory.CreateContext(cfgNonAr, node, ECoreType.sing_box) with
            {
                IsTunEnabled = true,
                ProtectCoreTypeList = [ECoreType.sing_box],
            };
            var sboxNonAr = JsonUtils.Deserialize<SingboxConfig>(new CoreConfigSingboxService(ctxNonAr).GenerateClientConfigContent().Data!.ToString())!;
            var coreProcDirectIdx = sboxNonAr.route.rules.FindIndex(r => r.outbound == Global.DirectTag && r.process_path?.Contains(stubExePath) == true);
            var rejectAllIdx = sboxNonAr.route.rules.FindIndex(IsFlatUnconditionalUdp443Reject);
            await (coreProcDirectIdx >= 0 && rejectAllIdx > coreProcDirectIdx).Should().BeTrue();
        }
        finally
        {
            if (createdStub && File.Exists(stubExePath))
            {
                File.Delete(stubExePath);
            }
        }
    }

    [Test]
    public async Task GenerateClientConfigContent_QuicDirectOnly_ShouldHandlePortRangeNestedLogicalPreSniffGoogleHoistingUdpSkipSniffAndXrayIsolation()
    {
        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-quic-adv", "quic-adv");

        // Routing table where 阻断udp443 + 绕过局域网IP precede 代理Google (so 代理Google is hoisted before sniff!),
        // followed by port_range proxy rules, nested logical proxy rule (domain + negated IP + multi-type process), and CN direct rules.
        var routingItem = new RoutingItem
        {
            Id = "r-quic-adv",
            Remarks = "quic-adv",
            FinalOutboundTag = Global.DirectTag,
            DomainStrategy = Global.AsIs,
            DomainStrategy4Singbox = string.Empty,
            RuleSet = JsonUtils.Serialize(new List<RulesItem>
            {
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "阻断udp443",
                    OutboundTag = Global.BlockTag,
                    Network = "udp",
                    Port = "443",
                },
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "绕过局域网IP",
                    OutboundTag = Global.DirectTag,
                    Ip = ["geoip:private"],
                },
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "代理Google",
                    OutboundTag = Global.ProxyTag,
                    Domain = ["geosite:google"],
                },
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "proxy-port-range-covering-443",
                    OutboundTag = Global.ProxyTag,
                    Port = "80,400-500",
                    Domain = ["domain:range443.example"],
                },
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "proxy-port-range-not-covering-443",
                    OutboundTag = Global.ProxyTag,
                    Port = "1000-2000",
                    Domain = ["domain:no443.example"],
                },
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "proxy-tcp-only",
                    OutboundTag = Global.ProxyTag,
                    Network = "tcp",
                    Port = "443",
                    Domain = ["domain:tcponly.example"],
                },
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "proxy-nested-logical",
                    OutboundTag = Global.ProxyTag,
                    Port = "80,400-450",
                    Domain = ["domain:nested.example"],
                    Ip = ["!geoip:cn"],
                    Process = ["chrome", "/opt/browser/chromium"],
                },
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "绕过中国IP",
                    OutboundTag = Global.DirectTag,
                    Ip = ["geoip:cn"],
                },
                new()
                {
                    Enabled = true,
                    RuleType = ERuleType.Routing,
                    Remarks = "绕过中国域名",
                    OutboundTag = Global.DirectTag,
                    Domain = ["geosite:cn"],
                },
            }),
        };

        var cfg = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        cfg.CoreBasicItem.QuicPolicy4Sbox = Global.SingboxQuicPolicyDirectOnly;
        cfg.TunModeItem.EnableTun = true;
        cfg.TunModeItem.AutoRoute = true;
        cfg.TunModeItem.AutoRedirect = true;
        cfg.TunModeItem.AutoBypassDirectRules = true;
        cfg.TunModeItem.EnableTunDnsReverseMapping = true;
        cfg.SimpleDNSItem.BlockBindingQuery = true;
        CoreConfigTestFactory.BindAppManagerConfig(cfg);

        var ctx = LinuxTunValidator.ValidateAndBuildSnapshot(
            CoreConfigTestFactory.CreateContext(cfg, node, ECoreType.sing_box) with
            {
                IsLinux = true,
                IsWindows = false,
                IsTunEnabled = true,
                RoutingItem = routingItem,
            },
            NodeValidatorResult.Empty(),
            hasIndependentPreCore: false,
            singboxVersionOverride: new Version(1, 14, 13));

        var sbox = JsonUtils.Deserialize<SingboxConfig>(new CoreConfigSingboxService(ctx).GenerateClientConfigContent().Data!.ToString())!;
        var rules = sbox.route.rules;
        var sniffIdx = rules.FindIndex(r => r.action == "sniff");
        await (sniffIdx > 0).Should().BeTrue();

        // 1. Google proxy rule MUST retain pre-sniff hoisting, keep network == null, and have its paired logical reject immediately before it!
        var preSniffRules = rules.Take(sniffIdx).ToList();
        var hoistedGoogleIdx = preSniffRules.FindIndex(r => r.outbound == Global.ProxyTag && r.rule_set?.Contains("geosite-google") == true);
        await (hoistedGoogleIdx > 0).Should().BeTrue();
        await preSniffRules[hoistedGoogleIdx].network.Should().BeNull();

        var hoistedGooglePair = preSniffRules[hoistedGoogleIdx - 1];
        await hoistedGooglePair.type.Should().BeEqualTo("logical");
        await hoistedGooglePair.mode.Should().BeEqualTo("and");
        await hoistedGooglePair.action.Should().BeEqualTo("reject");
        await hoistedGooglePair.outbound.Should().BeNull();
        await hoistedGooglePair.rules![0].network!.SequenceEqual(["udp"]).Should().BeTrue();
        await hoistedGooglePair.rules[0].port!.SequenceEqual([443]).Should().BeTrue();
        await hoistedGooglePair.rules[1].rule_set!.SequenceEqual(["geosite-google"]).Should().BeTrue();
        await hoistedGooglePair.rules[1].outbound.Should().BeNull();

        // FakeIP / known-domain Google TCP matches hoisted Google proxy BEFORE sniff, while Google UDP 443 is rejected BEFORE sniff!
        var preSniffGoogleTcp = SimulateRoute(sbox, new("tcp", 443, Inbound: "tun", PreKnownDomain: "www.google.com", RuleSets: ["geosite-google"]));
        await preSniffGoogleTcp.Decision.Should().BeEqualTo("proxy");
        await preSniffGoogleTcp.RanSniff.Should().BeFalse();

        var preSniffGoogleUdp = SimulateRoute(sbox, new("udp", 443, Inbound: "tun", PreKnownDomain: "www.google.com", RuleSets: ["geosite-google"]));
        await preSniffGoogleUdp.Decision.Should().BeEqualTo("reject");
        await preSniffGoogleUdp.RanSniff.Should().BeFalse();

        // 2. Domestic UDP (both UDP 443 QUIC and UDP 27015) with DNS reverse-mapped domain + geoip-cn skips sniff and enters bypass!
        var domesticQuicWithRevDns = SimulateRoute(sbox, new("udp", 443, Inbound: "tun", PreKnownDomain: "www.bilibili.com", RuleSets: ["geosite-cn", "geoip-cn"]));
        await domesticQuicWithRevDns.RanSniff.Should().BeFalse();
        await domesticQuicWithRevDns.Decision.Should().BeEqualTo("bypass");

        var domesticGameUdpWithRevDns = SimulateRoute(sbox, new("udp", 27015, Inbound: "tun", PreKnownDomain: "relay.perfectworld.com", RuleSets: ["geoip-cn"]));
        await domesticGameUdpWithRevDns.RanSniff.Should().BeFalse();
        await domesticGameUdpWithRevDns.Decision.Should().BeEqualTo("bypass");

        // UDP without reverse-mapped domain or to foreign IP still runs sniff
        var unknownDomainUdp = SimulateRoute(sbox, new("udp", 443, Inbound: "tun", PreKnownDomain: null, SniffedDomain: "www.google.com", RuleSets: ["geosite-google"]));
        await unknownDomainUdp.RanSniff.Should().BeTrue();
        await unknownDomainUdp.Decision.Should().BeEqualTo("reject");

        var foreignRevDnsUdp = SimulateRoute(sbox, new("udp", 443, Inbound: "tun", PreKnownDomain: "cdn.example.net", RuleSets: []));
        await foreignRevDnsUdp.RanSniff.Should().BeTrue();
        await foreignRevDnsUdp.Decision.Should().BeEqualTo("direct");

        // 3. Port-range & TCP-only & Nested-logical proxy rules
        var rangeProxyIdx = rules.FindLastIndex(r => r.outbound == Global.ProxyTag && r.domain_suffix?.Contains("range443.example") == true);
        await (rangeProxyIdx > sniffIdx).Should().BeTrue();
        // Original rule's port & port_range must NOT be overwritten
        await rules[rangeProxyIdx].port!.SequenceEqual([80]).Should().BeTrue();
        await rules[rangeProxyIdx].port_range!.SequenceEqual(["400:500"]).Should().BeTrue();
        await rules[rangeProxyIdx].network.Should().BeNull();
        await rules[rangeProxyIdx - 1].action.Should().BeEqualTo("reject");
        await rules[rangeProxyIdx - 1].type.Should().BeEqualTo("logical");

        // Proxy rules that cannot match UDP 443 (port 1000:2000 or network=tcp) must NOT have paired reject rules inserted before them
        var no443ProxyIdx = rules.FindLastIndex(r => r.outbound == Global.ProxyTag && r.domain_suffix?.Contains("no443.example") == true);
        await (rules[no443ProxyIdx - 1].action == "reject").Should().BeFalse();
        var tcpOnlyProxyIdx = rules.FindLastIndex(r => r.outbound == Global.ProxyTag && r.domain_suffix?.Contains("tcponly.example") == true);
        await (rules[tcpOnlyProxyIdx - 1].action == "reject").Should().BeFalse();

        // Port-range simulation: UDP 443 rejected, UDP 444 proxied, TCP 443 proxied
        await SimulateRoute(sbox, new("udp", 443, SniffedDomain: "a.range443.example")).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(sbox, new("udp", 444, SniffedDomain: "a.range443.example")).Decision.Should().BeEqualTo("proxy");
        await SimulateRoute(sbox, new("tcp", 443, SniffedDomain: "a.range443.example")).Decision.Should().BeEqualTo("proxy");

        // Nested logical simulation: (port 80 or 400:450) && domain:nested.example && !geoip-cn && (chrome OR /opt/browser/chromium)
        var procPath = Utils.IsWindows() ? @"\opt\browser\chromium" : "/opt/browser/chromium";
        await SimulateRoute(sbox, new("udp", 443, SniffedDomain: "app.nested.example", ProcessName: Utils.GetExeName("chrome"))).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(sbox, new("udp", 443, SniffedDomain: "app.nested.example", ProcessPath: procPath)).Decision.Should().BeEqualTo("reject");
        await SimulateRoute(sbox, new("tcp", 443, SniffedDomain: "app.nested.example", ProcessName: Utils.GetExeName("chrome"))).Decision.Should().BeEqualTo("proxy");
        // Non-matching process falls through to final=direct (allowing UDP 443!)
        await SimulateRoute(sbox, new("udp", 443, SniffedDomain: "app.nested.example", ProcessName: Utils.GetExeName("curl"))).Decision.Should().BeEqualTo("direct");
        // Matching geoip-cn fails !geoip-cn so it falls through to geoip-cn -> bypass!
        await SimulateRoute(sbox, new("udp", 443, SniffedDomain: "app.nested.example", ProcessName: Utils.GetExeName("chrome"), RuleSets: ["geoip-cn"])).Decision.Should().BeEqualTo("bypass");

        // BlockBindingQuery preserved in DNS without NXDOMAIN
        await (sbox.dns?.rules ?? []).Any(r => r.rcode == "NXDOMAIN").Should().BeFalse();
        await (sbox.dns?.rules ?? []).Any(r => r.action == "predefined" && r.rcode == "NOERROR" && r.query_type != null && r.query_type.SequenceEqual([64, 65])).Should().BeTrue();

        // 4. Fallback when no managed direct geoip exists: conditional sniff retains network=["tcp"]
        var noGeoIpRouting = new RoutingItem
        {
            Id = "r-no-geoip",
            Remarks = "no-geoip",
            DomainStrategy = Global.AsIs,
            DomainStrategy4Singbox = string.Empty,
            RuleSet = JsonUtils.Serialize(new List<RulesItem>
            {
                new() { Enabled = true, RuleType = ERuleType.Routing, OutboundTag = Global.DirectTag, Domain = ["geosite:cn"] },
            }),
        };
        var sboxNoGeoIp = JsonUtils.Deserialize<SingboxConfig>(
            new CoreConfigSingboxService(ctx with { RoutingItem = noGeoIpRouting }).GenerateClientConfigContent().Data!.ToString())!;
        var fallbackSniff = sboxNoGeoIp.route.rules.Single(r => r.action == "sniff");
        await fallbackSniff.type.Should().BeNull();
        await fallbackSniff.inbound!.SequenceEqual(["tun"]).Should().BeTrue();
        await fallbackSniff.network!.SequenceEqual(["tcp"]).Should().BeTrue();
        await fallbackSniff.domain_regex!.SequenceEqual(["."]).Should().BeTrue();
        await fallbackSniff.invert.Should().BeEqualTo(true);

        // 5. Xray core config generation must be completely unaffected by QuicPolicy4Sbox
        var xrayNode = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "n-xray", "xray");
        string BuildXrayWithPolicy(string quicPolicy)
        {
            var xCfg = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
            xCfg.CoreBasicItem.QuicPolicy4Sbox = quicPolicy;
            CoreConfigTestFactory.BindAppManagerConfig(xCfg);
            var xCtx = CoreConfigTestFactory.CreateContext(xCfg, xrayNode, ECoreType.Xray) with { RoutingItem = routingItem };
            var xRet = new CoreConfigV2rayService(xCtx).GenerateClientConfigContent();
            return xRet.Data!.ToString()!;
        }
        var xrayAllow = BuildXrayWithPolicy(Global.SingboxQuicPolicyAllowAll);
        var xrayDirectOnly = BuildXrayWithPolicy(Global.SingboxQuicPolicyDirectOnly);
        var xrayRejectAll = BuildXrayWithPolicy(Global.SingboxQuicPolicyRejectAll);
        await xrayAllow.Should().BeEqualTo(xrayDirectOnly);
        await xrayRejectAll.Should().BeEqualTo(xrayDirectOnly);
    }

    private static bool IsFlatUnconditionalUdp443Reject(Rule4Sbox r)
    {
        return r.action == "reject"
               && r.type is null or "default"
               && r.network is ["udp"]
               && r.port is [443]
               && r.domain is null
               && r.domain_suffix is null
               && r.domain_keyword is null
               && r.domain_regex is null
               && r.rule_set is null
               && r.ip_cidr is null
               && r.ip_is_private is not true
               && r.clash_mode is null
               && r.inbound is null
               && r.process_name is null
               && r.process_path is null;
    }

    private sealed record SimulatedFlow(
        string Network,
        int Port,
        string Inbound = "tun",
        string ClashMode = "Rule",
        string? Domain = null,
        string? PreKnownDomain = null,
        string? SniffedDomain = null,
        string? Ip = null,
        bool IpIsPrivate = false,
        IReadOnlyCollection<string>? RuleSets = null,
        string? ProcessName = null,
        string? ProcessPath = null);

    private static (string Decision, bool RanSniff) SimulateRoute(SingboxConfig cfg, SimulatedFlow flow)
    {
        var currentDomain = flow.PreKnownDomain ?? flow.Domain;
        var ranSniff = false;

        foreach (var rule in cfg.route.rules)
        {
            if (!MatchesSimulatedRule(rule, flow, currentDomain))
            {
                continue;
            }

            switch (rule.action)
            {
                case "sniff":
                    ranSniff = true;
                    currentDomain ??= flow.SniffedDomain;
                    continue;
                case "resolve" or "route-options":
                    continue;
                case "hijack-dns":
                    return ("hijack-dns", ranSniff);
                case "reject":
                    return ("reject", ranSniff);
                case "bypass":
                    return ("bypass", ranSniff);
                case null or "route":
                    if (!string.IsNullOrEmpty(rule.outbound))
                    {
                        return (rule.outbound, ranSniff);
                    }
                    break;
            }
        }

        return (cfg.route.final ?? Global.ProxyTag, ranSniff);
    }

    private static bool MatchesSimulatedRule(Rule4Sbox rule, SimulatedFlow flow, string? currentDomain)
    {
        bool matched;
        if (string.Equals(rule.type, "logical", StringComparison.OrdinalIgnoreCase))
        {
            var children = rule.rules ?? [];
            matched = string.Equals(rule.mode, "or", StringComparison.OrdinalIgnoreCase)
                ? children.Any(c => MatchesSimulatedRule(c, flow, currentDomain))
                : children.All(c => MatchesSimulatedRule(c, flow, currentDomain));
        }
        else
        {
            matched = MatchesSimulatedDefaultRule(rule, flow, currentDomain);
        }

        return rule.invert == true ? !matched : matched;
    }

    private static bool MatchesSimulatedDefaultRule(Rule4Sbox rule, SimulatedFlow flow, string? currentDomain)
    {
        if (!string.IsNullOrEmpty(rule.clash_mode)
            && !string.Equals(rule.clash_mode, flow.ClashMode, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        if (rule.inbound is { Count: > 0 }
            && !rule.inbound.Any(i => string.Equals(i, flow.Inbound, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }
        if (rule.network is { Count: > 0 }
            && !rule.network.Any(n => string.Equals(n, flow.Network, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }
        if (rule.protocol is { Count: > 0 })
        {
            return false;
        }

        if (rule.port is { Count: > 0 } || rule.port_range is { Count: > 0 })
        {
            var portMatched = rule.port?.Contains(flow.Port) == true
                              || (rule.port_range?.Any(pr =>
                              {
                                  var p = pr.Split(':');
                                  return p.Length == 2 && int.TryParse(p[0], out var s) && int.TryParse(p[1], out var e) && flow.Port >= s && flow.Port <= e;
                              }) == true);
            if (!portMatched)
            {
                return false;
            }
        }

        // Destination address / domain / rule_set OR-group in sing-box DefaultRule
        var hasDestGroup = rule.domain is { Count: > 0 }
                           || rule.domain_suffix is { Count: > 0 }
                           || rule.domain_keyword is { Count: > 0 }
                           || rule.domain_regex is { Count: > 0 }
                           || rule.ip_cidr is { Count: > 0 }
                           || rule.ip_is_private == true
                           || rule.rule_set is { Count: > 0 };
        if (hasDestGroup)
        {
            var destMatched = false;
            if (!string.IsNullOrEmpty(currentDomain))
            {
                destMatched |= rule.domain?.Any(d => string.Equals(d, currentDomain, StringComparison.OrdinalIgnoreCase)) == true;
                destMatched |= rule.domain_suffix?.Any(s =>
                    string.Equals(currentDomain, s.TrimStart('.'), StringComparison.OrdinalIgnoreCase)
                    || currentDomain.EndsWith("." + s.TrimStart('.'), StringComparison.OrdinalIgnoreCase)) == true;
                destMatched |= rule.domain_keyword?.Any(k => currentDomain.Contains(k, StringComparison.OrdinalIgnoreCase)) == true;
                destMatched |= rule.domain_regex?.Any(rx => Regex.IsMatch(currentDomain, rx)) == true;
            }
            if (rule.ip_is_private == true && flow.IpIsPrivate)
            {
                destMatched = true;
            }
            if (rule.ip_cidr is { Count: > 0 } && !string.IsNullOrEmpty(flow.Ip))
            {
                destMatched |= rule.ip_cidr.Any(c => string.Equals(c.Split('/')[0], flow.Ip, StringComparison.OrdinalIgnoreCase));
            }
            if (rule.rule_set is { Count: > 0 } && flow.RuleSets is { Count: > 0 })
            {
                destMatched |= rule.rule_set.Any(rs =>
                {
                    if (rs.StartsWith("geosite-", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(currentDomain))
                    {
                        return false;
                    }
                    return flow.RuleSets.Contains(rs, StringComparer.OrdinalIgnoreCase);
                });
            }

            if (!destMatched)
            {
                return false;
            }
        }

        var hasProcGroup = rule.process_name is { Count: > 0 } || rule.process_path is { Count: > 0 };
        if (hasProcGroup)
        {
            var procMatched = (!string.IsNullOrEmpty(flow.ProcessName)
                               && rule.process_name?.Any(p => string.Equals(p, flow.ProcessName, StringComparison.OrdinalIgnoreCase)) == true)
                              || (!string.IsNullOrEmpty(flow.ProcessPath)
                                  && rule.process_path?.Any(p => string.Equals(p, flow.ProcessPath, StringComparison.OrdinalIgnoreCase)) == true);
            if (!procMatched)
            {
                return false;
            }
        }

        return true;
    }

    private static async Task WriteValidTestSrsStubAsync(string path, byte extraByte = 0x00)
    {
        await using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        // sing-box .srs magic ("SRS") + version 1 + valid zlib-compressed non-empty payload
        await fs.WriteAsync(new byte[] { (byte)'S', (byte)'R', (byte)'S', 0x01 });
        await using var zlib = new ZLibStream(fs, CompressionLevel.Fastest, leaveOpen: true);
        await zlib.WriteAsync(new byte[] { 0x01, 0x00, 0xFF, extraByte });
    }
}
