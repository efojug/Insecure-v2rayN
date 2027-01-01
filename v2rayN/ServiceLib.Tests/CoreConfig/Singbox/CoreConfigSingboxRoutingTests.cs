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
            await rules[sniffIdx].rules![0].network!.SequenceEqual(["tcp"]).Should().BeTrue();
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

            var processRule = mainRules.Single(r => r.type == "logical");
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

    private static async Task WriteValidTestSrsStubAsync(string path, byte extraByte = 0x00)
    {
        await using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        // sing-box .srs magic ("SRS") + version 1 + valid zlib-compressed non-empty payload
        await fs.WriteAsync(new byte[] { (byte)'S', (byte)'R', (byte)'S', 0x01 });
        await using var zlib = new ZLibStream(fs, CompressionLevel.Fastest, leaveOpen: true);
        await zlib.WriteAsync(new byte[] { 0x01, 0x00, 0xFF, extraByte });
    }
}
