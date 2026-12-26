namespace ServiceLib.Tests.CoreConfig.Singbox;

public class CoreConfigSingboxRoutingTests : CoreConfigSingboxServiceTestsBase
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task GenerateClientConfigContent_TunBridge_ShouldWrapDirectRulesWithOrWithoutSniffing(bool sniffingEnabled)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        config.TunModeItem.EnableBridge = true;
        config.Inbound.First().SniffingEnabled = sniffingEnabled;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-bridge", "bridge-node");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsTunEnabled = true,
            RoutingItem = new RoutingItem
            {
                Id = "r-bridge",
                Remarks = "bridge-direct",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.BlockTag,
                        Ip = ["2.2.2.2"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Ip = ["1.1.1.1"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            },
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        var bridgeRules = cfg.route.rules.Where(r =>
            r.outbound == Global.SingboxBridgeTag
            && r.inbound?.Contains("tun") == true
            && r.ip_cidr?.Contains("1.1.1.1") == true).ToList();

        await bridgeRules.Count().Should().BeEqualTo(1);
        if (sniffingEnabled)
        {
            var bridgeRuleIndex = cfg.route.rules.IndexOf(bridgeRules[0]);
            var sniffRuleIndex = cfg.route.rules.FindIndex(r => r.action == "sniff");
            await (bridgeRuleIndex < sniffRuleIndex).Should().BeTrue();
        }
        var rejectRuleIndex = cfg.route.rules.FindIndex(r =>
            r.action == "reject" && r.ip_cidr?.Contains("2.2.2.2") == true);
        await (rejectRuleIndex >= 0 && rejectRuleIndex < cfg.route.rules.IndexOf(bridgeRules[0]))
            .Should().BeTrue();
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
            await File.WriteAllBytesAsync(localSrsFile, [0x01, 0x02]);
            await File.WriteAllBytesAsync(sharedGeoIpSrsFile, [0x01, 0x02]);

            var customRulesetFile = Path.Combine(tempDir, "custom-rulesets.json");
            await File.WriteAllTextAsync(customRulesetFile, """
                [
                  {
                    "tag": "tun-inline-ipset",
                    "type": "inline",
                    "rules": [
                      { "ip_cidr": ["198.51.100.0/24", "2001:db8:10::/48"] }
                    ]
                  }
                ]
                """);

            var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            config.TunModeItem.EnableTun = true;
            config.TunModeItem.AutoRoute = true;
            config.TunModeItem.AutoRedirect = true;
            config.TunModeItem.RouteExcludeAddressSet = ["lan-only-ipset", "geoip-shared-lan", "tun-inline-ipset"];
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
            await tun.route_exclude_address_set!.SequenceEqual(["lan-only-ipset", "geoip-shared-lan", "tun-inline-ipset"]).Should().BeTrue();
            await cfg.route.rule_set!.Count(rs => rs.tag == "lan-only-ipset").Should().BeEqualTo(1);
            await cfg.route.rule_set!.Count(rs => rs.tag == "tun-inline-ipset").Should().BeEqualTo(1);
            await cfg.route.rule_set!.Count(rs => rs.tag == "geoip-shared-lan").Should().BeEqualTo(1);
            await (cfg.http_clients is null).Should().BeTrue();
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
        config.TunModeItem.PreMatchBypassRules =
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
        _ = LinuxTunValidator.ValidateAndBuildSnapshot(baseCtx, dns53Validator, hasIndependentPreCore: false);
        await dns53Validator.Success.Should().BeFalse();

        // UDP 443 in pre-match bypass emits shadow warning when routing blocks UDP 443
        config.TunModeItem.PreMatchBypassRules =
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
        _ = LinuxTunValidator.ValidateAndBuildSnapshot(baseCtx, udp443Validator, hasIndependentPreCore: false);
        await udp443Validator.Success.Should().BeTrue();
        await udp443Validator.Warnings.Should().NotBeEmpty();
    }
}
