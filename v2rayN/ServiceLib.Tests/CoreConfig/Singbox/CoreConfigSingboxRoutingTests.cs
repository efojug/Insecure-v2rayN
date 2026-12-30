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
            await resolvedLocalSrc.path!.Should().NotBeEqualTo(Path.GetFullPath(localSourceRuleset));
            await resolvedLocalSrs.path!.Should().NotBeEqualTo(Path.GetFullPath(localSrsFile));
            await (cfg.http_clients is null).Should().BeTrue();

            // In-place replacement of original source files with an illegal IP+port rule-set must NOT affect the validated snapshot!
            await File.WriteAllTextAsync(localSourceRuleset, """{"version":2,"rules":[{"ip_cidr":["198.51.100.0/24"],"port":[27000]}]}""");
            await File.WriteAllBytesAsync(localSrsFile, [0x01, 0x02]);

            var afterSourceSwapResult = new CoreConfigSingboxService(ctx).GenerateClientConfigContent();
            await afterSourceSwapResult.Success.Should().BeTrue();
            await LinuxTunValidator.VerifyFinalLinuxTunCandidateJson(afterSourceSwapResult.Data!.ToString(), ctx.LinuxTunOptions!, out var swapVerifyErr)
                .Should().BeTrue().Because(swapVerifyErr ?? string.Empty);
            var pinnedJsonText = await File.ReadAllTextAsync(resolvedLocalSrc.path!);
            await pinnedJsonText.Should().NotContain("27000");

            // Tampering with or deleting the pinned snapshot copy itself must be rejected immediately (never degrading to remote)
            await File.WriteAllTextAsync(resolvedLocalSrc.path!, """{"version":2,"rules":[{"ip_cidr":["198.51.100.0/24"],"port":[27000]}]}""");
            var afterPinnedTamperGen = new CoreConfigSingboxService(ctx).GenerateClientConfigContent();
            await afterPinnedTamperGen.Success.Should().BeFalse();
            await LinuxTunValidator.VerifyFinalLinuxTunCandidateJson(afterSourceSwapResult.Data!.ToString(), ctx.LinuxTunOptions!, out _)
                .Should().BeFalse();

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
    public async Task ValidateAndBuildSnapshot_25HourOldActiveRollbackAndCandidateSnapshots_ShouldNotBeDeletedPrematurely()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"v2rayn-tun-25h-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var srsA = Path.Combine(tempDir, "ipset-a.srs");
            var srsB = Path.Combine(tempDir, "ipset-b.srs");
            var srsUncommitted = Path.Combine(tempDir, "ipset-uncommitted.srs");
            await WriteValidTestSrsStubAsync(srsA, extraByte: 0x01);
            await WriteValidTestSrsStubAsync(srsB, extraByte: 0x02);
            await WriteValidTestSrsStubAsync(srsUncommitted, extraByte: 0x03);

            var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");

            // 1. Active configuration uses rule-set A; backdate A's pinned snapshot to 25 hours ago.
            var cfgA = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            cfgA.TunModeItem.EnableTun = true;
            cfgA.TunModeItem.AutoRoute = true;
            cfgA.TunModeItem.AutoRedirect = true;
            cfgA.TunModeItem.RouteExcludeAddressSet = ["ipset-a"];
            CoreConfigTestFactory.BindAppManagerConfig(cfgA);

            var valA = NodeValidatorResult.Empty();
            var ctxA = LinuxTunValidator.ValidateAndBuildSnapshot(
                CoreConfigTestFactory.CreateContext(cfgA, node, ECoreType.sing_box) with { IsLinux = true, IsWindows = false, IsTunEnabled = true },
                valA,
                hasIndependentPreCore: false,
                singboxVersionOverride: new Version(1, 14, 11),
                localSrssDirOverride: tempDir);
            await valA.Success.Should().BeTrue();
            var pinnedPathA = ctxA.LinuxTunOptions!.VerifiedExcludeRulesets!["ipset-a"].path!;
            await File.Exists(pinnedPathA).Should().BeTrue();
            File.SetLastWriteTimeUtc(pinnedPathA, DateTime.UtcNow.AddHours(-25));

            // 2. Build candidate B using new rule-set B, where B later fails (or succeeds as candidate build); A's 25h copy must NEVER be deleted during build!
            var cfgB = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            cfgB.TunModeItem.EnableTun = true;
            cfgB.TunModeItem.AutoRoute = true;
            cfgB.TunModeItem.AutoRedirect = true;
            cfgB.TunModeItem.RouteExcludeAddressSet = ["ipset-b"];
            var valB = NodeValidatorResult.Empty();
            var ctxB = LinuxTunValidator.ValidateAndBuildSnapshot(
                CoreConfigTestFactory.CreateContext(cfgB, node, ECoreType.sing_box) with { IsLinux = true, IsWindows = false, IsTunEnabled = true },
                valB,
                hasIndependentPreCore: false,
                singboxVersionOverride: new Version(1, 14, 11),
                localSrssDirOverride: tempDir);
            await valB.Success.Should().BeTrue();
            await File.Exists(pinnedPathA).Should().BeTrue().Because("building candidate B must never delete running instance A's 25-hour-old snapshot");

            var genA = new CoreConfigSingboxService(ctxA).GenerateClientConfigContent();
            await genA.Success.Should().BeTrue();
            await LinuxTunValidator.VerifyFinalLinuxTunCandidateJson(genA.Data!.ToString(), ctxA.LinuxTunOptions, out var verifyAErr)
                .Should().BeTrue().Because(verifyAErr ?? string.Empty);

            // 3. Even after B commits as active (with A retained as rollback, plus an uncommitted live candidate), post-commit cleanup must keep all three,
            //    while pruning an unreferenced 25-hour-old orphan file.
            var cfgUncommitted = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            cfgUncommitted.TunModeItem.EnableTun = true;
            cfgUncommitted.TunModeItem.AutoRoute = true;
            cfgUncommitted.TunModeItem.AutoRedirect = true;
            cfgUncommitted.TunModeItem.RouteExcludeAddressSet = ["ipset-uncommitted"];
            var valU = NodeValidatorResult.Empty();
            var ctxUncommitted = LinuxTunValidator.ValidateAndBuildSnapshot(
                CoreConfigTestFactory.CreateContext(cfgUncommitted, node, ECoreType.sing_box) with { IsLinux = true, IsWindows = false, IsTunEnabled = true },
                valU,
                hasIndependentPreCore: false,
                singboxVersionOverride: new Version(1, 14, 11),
                localSrssDirOverride: tempDir);
            await valU.Success.Should().BeTrue();
            var pinnedPathB = ctxB.LinuxTunOptions!.VerifiedExcludeRulesets!["ipset-b"].path!;
            var pinnedPathU = ctxUncommitted.LinuxTunOptions!.VerifiedExcludeRulesets!["ipset-uncommitted"].path!;
            File.SetLastWriteTimeUtc(pinnedPathB, DateTime.UtcNow.AddHours(-25));
            File.SetLastWriteTimeUtc(pinnedPathU, DateTime.UtcNow.AddHours(-25));

            var snapshotStoreDir = Path.Combine(tempDir, ".verified-rulesets");
            var orphanPath = Path.Combine(snapshotStoreDir, "orphan-old-deadbeef01234567.srs");
            await WriteValidTestSrsStubAsync(orphanPath, extraByte: 0x09);
            File.SetLastWriteTimeUtc(orphanPath, DateTime.UtcNow.AddHours(-25));

            LinuxTunValidator.PruneStaleRuleSetSnapshotsAfterCommit(
                snapshotStoreDir,
                protectedContexts: [ctxB, ctxA]);

            await File.Exists(pinnedPathB).Should().BeTrue().Because("active instance B snapshot must be preserved");
            await File.Exists(pinnedPathA).Should().BeTrue().Because("rollback instance A 25h snapshot must be preserved");
            await File.Exists(pinnedPathU).Should().BeTrue().Because("uncommitted live candidate snapshot must be preserved");
            await File.Exists(orphanPath).Should().BeFalse().Because("unreferenced >24h orphan snapshot should be pruned post-commit");

            GC.KeepAlive(ctxUncommitted);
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
    public async Task PruneStaleRuleSetSnapshots_ConcurrentWithCandidateReusing25HourSnapshot_ShouldNeverLoseFile()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"v2rayn-tun-race-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var srsRace = Path.Combine(tempDir, "ipset-race.srs");
            await WriteValidTestSrsStubAsync(srsRace, extraByte: 0x42);
            var snapshotStoreDir = Path.Combine(tempDir, ".verified-rulesets");

            var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-race", "race");
            var cfg = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            cfg.TunModeItem.EnableTun = true;
            cfg.TunModeItem.AutoRoute = true;
            cfg.TunModeItem.AutoRedirect = true;
            cfg.TunModeItem.RouteExcludeAddressSet = ["ipset-race"];
            CoreConfigTestFactory.BindAppManagerConfig(cfg);

            for (var round = 0; round < 35; round++)
            {
                // Pre-stage an old (>24h) unreferenced content-addressed file on disk before concurrent prune + reuse
                if (Directory.Exists(snapshotStoreDir))
                {
                    foreach (var f in Directory.GetFiles(snapshotStoreDir))
                    {
                        File.SetLastWriteTimeUtc(f, DateTime.UtcNow.AddHours(-25));
                    }
                }

                using var barrier = new Barrier(2);
                var pruneTask = Task.Run(() =>
                {
                    barrier.SignalAndWait();
                    LinuxTunValidator.PruneStaleRuleSetSnapshotsAfterCommit(
                        snapshotStoreDir,
                        protectedContexts: []);
                });

                var buildTask = Task.Run(async () =>
                {
                    barrier.SignalAndWait();
                    var val = NodeValidatorResult.Empty();
                    var ctx = await LinuxTunValidator.ValidateAndBuildSnapshotAsync(
                        CoreConfigTestFactory.CreateContext(cfg, node, ECoreType.sing_box) with
                        {
                            IsLinux = true,
                            IsWindows = false,
                            IsTunEnabled = true,
                        },
                        val,
                        hasIndependentPreCore: false,
                        singboxVersionOverride: new Version(1, 14, 11),
                        localSrssDirOverride: tempDir);
                    return (val, ctx);
                });

                await pruneTask;
                var (valResult, builtCtx) = await buildTask;

                await valResult.Success.Should().BeTrue().Because($"round {round}: {string.Join("; ", valResult.Errors)}");
                var pinnedPath = builtCtx.LinuxTunOptions!.VerifiedExcludeRulesets!["ipset-race"].path!;
                await File.Exists(pinnedPath).Should().BeTrue().Because($"round {round}: reused snapshot file disappeared under concurrent prune");

                var gen = new CoreConfigSingboxService(builtCtx).GenerateClientConfigContent();
                await gen.Success.Should().BeTrue();
                await LinuxTunValidator.VerifyFinalLinuxTunCandidateJson(gen.Data!.ToString(), builtCtx.LinuxTunOptions, out var verifyErr)
                    .Should().BeTrue().Because($"round {round}: {verifyErr}");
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

    private static async Task WriteValidTestSrsStubAsync(string path, byte extraByte = 0x00)
    {
        await using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        // sing-box .srs magic ("SRS") + version 1 + valid zlib-compressed non-empty payload
        await fs.WriteAsync(new byte[] { (byte)'S', (byte)'R', (byte)'S', 0x01 });
        await using var zlib = new ZLibStream(fs, CompressionLevel.Fastest, leaveOpen: true);
        await zlib.WriteAsync(new byte[] { 0x01, 0x00, 0xFF, extraByte });
    }
}
