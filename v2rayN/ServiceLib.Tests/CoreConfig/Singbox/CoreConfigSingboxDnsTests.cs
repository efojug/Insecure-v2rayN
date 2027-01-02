namespace ServiceLib.Tests.CoreConfig.Singbox;

public class CoreConfigSingboxDnsTests : CoreConfigSingboxServiceTestsBase
{
    [Test]
    public async Task GenerateClientConfigContent_BootstrapDNS_ShouldConfigurePureIPResolver()
    {
        var bootstrapDns = "8.8.8.8";
        var config = CoreConfigTestFactory.CreateConfigWithBootstrapDNS(ECoreType.sing_box, bootstrapDns);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        await config.SimpleDNSItem.BootstrapDNS.Should().BeEqualTo(bootstrapDns);

        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        var bootstrapServer = cfg.dns?.servers.FirstOrDefault(s => s.tag == Global.SingboxLocalDNSTag);
        await bootstrapServer.Should().NotBeNull();
        await bootstrapServer!.server.Should().Contain(bootstrapDns);
    }

    [Test]
    public async Task GenerateClientConfigContent_DnsFallback_LastRuleDirect_ShouldUseDirectFinalDns()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.SimpleDNSItem.DirectDNS = "1.1.1.1";
        config.SimpleDNSItem.RemoteDNS = "9.9.9.9";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-direct-final",
                Remarks = "direct-final",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.Routing,
                        OutboundTag = Global.DirectTag,
                        Ip = ["0.0.0.0/0"],
                        Port = "0-65535",
                        Network = "tcp,udp",
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        await cfg.dns.final.Should().BeEqualTo(Global.SingboxDirectDNSTag);
    }

    [Test]
    public async Task GenerateClientConfigContent_DirectExpectedIPs_NonMatchingRegion_ShouldNotApplyExpectedRule()
    {
        var config =
            CoreConfigTestFactory.CreateConfigWithDirectExpectedIPs(ECoreType.sing_box, "192.168.0.0/16,geoip:cn");
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-dns-direct-unmatched",
                Remarks = "dns-direct-unmatched",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.DNS,
                        OutboundTag = Global.DirectTag,
                        Domain = ["geosite:us"],
                    }
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            }
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        var hasExpectedRule = cfg.dns.rules?.Any(r =>
            r.server == Global.SingboxDirectDNSTag
            && r.ip_cidr?.Contains("192.168.0.0/16") == true
            && r.rule_set?.Contains("geoip-cn") == true) ?? false;
        await hasExpectedRule.Should().BeFalse();
    }

    [Test]
    [Arguments("geosite:cn", "geosite-cn")]
    [Arguments("geosite:geolocation-cn", "geosite-geolocation-cn")]
    [Arguments("geosite:tld-cn", "geosite-tld-cn")]
    public async Task GenerateClientConfigContent_DirectExpectedIPs_RegionVariant_ShouldApplyExpectedRule(string domainTag,
        string expectedRuleSetTag)
    {
        var config =
            CoreConfigTestFactory.CreateConfigWithDirectExpectedIPs(ECoreType.sing_box, "192.168.0.0/16,geoip:cn");
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-dns-direct-variant",
                Remarks = "dns-direct-variant",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true, RuleType = ERuleType.DNS, OutboundTag = Global.ProxyTag, Domain = ["geosite:google"],
                    },
                    new()
                    {
                        Enabled = true, RuleType = ERuleType.DNS, OutboundTag = Global.DirectTag, Domain = [domainTag],
                    },
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            },
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        var hasExpectedRule = (cfg.dns.rules?.Any(r =>
                                  r.ip_cidr?.Contains("192.168.0.0/16") == true
                                  && r.action == "respond"
                                  && r.rule_set?.Contains("geoip-cn") == true) ?? false)
                              && (cfg.dns.rules?.Any(r =>
                                  r.server == Global.SingboxDirectDNSTag
                                  && r.rule_set?.Contains(expectedRuleSetTag) == true
                                  && r.action == "evaluate") ?? false);
        await hasExpectedRule.Should().BeTrue();
    }

    [Test]
    public async Task GenerateClientConfigContent_Hosts_ShouldPopulateHostsServerAndDomainResolver()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.SimpleDNSItem.Hosts = "resolver.example 1.1.1.1";
        config.SimpleDNSItem.DirectDNS = "https://resolver.example/dns-query";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        var hostsServer = cfg.dns.servers.FirstOrDefault(s => s.tag == Global.SingboxHostsDNSTag);
        await hostsServer.Should().NotBeNull();
        await hostsServer!.predefined.Should().ContainKey("resolver.example");
        await hostsServer.predefined!["resolver.example"].Should().Contain("1.1.1.1");

        var directServer = cfg.dns.servers.FirstOrDefault(s => s.tag == Global.SingboxDirectDNSTag);
        await directServer.Should().NotBeNull();
        await directServer!.domain_resolver.Should().BeEqualTo(Global.SingboxHostsDNSTag);
    }

    [Test]
    public async Task GenerateClientConfigContent_RawDnsEnabled_ShouldUseCustomDnsAndInjectLocalResolver()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var rawDns = new Dns4Sbox
        {
            servers =
            [
                new Server4Sbox { tag = "remote", type = "udp", server = "8.8.8.8", detour = Global.ProxyTag, }
            ],
            rules = [],
        };
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RawDnsItem = new DNSItem
            {
                Id = "dns-raw-1",
                Remarks = "raw",
                Enabled = true,
                CoreType = ECoreType.sing_box,
                NormalDNS = JsonUtils.Serialize(rawDns),
                DomainDNSAddress = "1.1.1.1",
            }
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        await cfg.dns.servers.Should().Contain(s => s.tag == "remote" && s.type == "udp" && s.server == "8.8.8.8");
        await cfg.dns.servers.Should().Contain(s => s.tag == Global.SingboxLocalDNSTag);
        await cfg.dns.rules.Should().Contain(r => r.clash_mode == nameof(ERuleMode.Global));
        await cfg.dns.rules.Should().Contain(r => r.clash_mode == nameof(ERuleMode.Direct));
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task GenerateClientConfigContent_MultiDnsServers_ShouldIncludeAllServers(bool parallelQuery)
    {
        var config =
            CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.SimpleDNSItem.ParallelQuery = parallelQuery;
        config.SimpleDNSItem.DirectDNS = "1.1.1.1,2.2.2.2";
        config.SimpleDNSItem.RemoteDNS = "3.3.3.3,4.4.4.4";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            RoutingItem = new RoutingItem
            {
                Id = "r-dns-direct-variant",
                Remarks = "dns-direct-variant",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.DNS,
                        OutboundTag = Global.ProxyTag,
                        Domain = ["geosite:google"],
                    },
                    new()
                    {
                        Enabled = true,
                        RuleType = ERuleType.DNS,
                        OutboundTag = Global.DirectTag,
                        Domain = ["geosite:cn"],
                    },
                }),
                DomainStrategy = Global.AsIs,
                DomainStrategy4Singbox = string.Empty,
            },
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        await cfg.dns.servers.Where(s => s.tag.StartsWith(Global.SingboxDirectDNSTagPrefix)).Should().HaveCount(2);
        await cfg.dns.servers.Where(s => s.tag.StartsWith(Global.SingboxRemoteDNSTagPrefix)).Should().HaveCount(2);
        if (parallelQuery)
        {
            await cfg.dns.rules.Should().Contain(r => r.race == true);
        }
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task GenerateClientConfigContent_ClashMode_MultipleServers_ShouldUseAllMatchingServers(bool parallelQuery)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.SimpleDNSItem.ParallelQuery = parallelQuery;
        config.SimpleDNSItem.DirectDNS = "1.1.1.1,2.2.2.2";
        config.SimpleDNSItem.RemoteDNS = "3.3.3.3,4.4.4.4";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);

        var cfg = GenerateConfig(context);

        foreach (var (clashMode, serverPrefix) in new[]
                 {
                     (nameof(ERuleMode.Global), Global.SingboxRemoteDNSTagPrefix),
                     (nameof(ERuleMode.Direct), Global.SingboxDirectDNSTagPrefix),
                 })
        {
            var evaluateRules = cfg.dns.rules
                .Where(r => r.clash_mode == clashMode && r.action == "evaluate")
                .ToList();
            var servers = evaluateRules.Select(r => r.server).OrderBy(s => s, StringComparer.Ordinal).ToList();
            await servers.SequenceEqual([$"{serverPrefix}1", $"{serverPrefix}2"]).Should().BeTrue();

            var respondRules = cfg.dns.rules
                .Where(r => r.action == "respond" && evaluateRules.Any(e => e.tag == r.match_response))
                .ToList();
            await respondRules.Should().HaveCount(2);
            await respondRules.All(r => (r.race == true) == parallelQuery).Should().BeTrue();
        }
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task GenerateClientConfigContent_ProtectDomain_MultipleServers_ShouldUseAllDirectServers(bool parallelQuery)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.SimpleDNSItem.ParallelQuery = parallelQuery;
        config.SimpleDNSItem.DirectDNS = "1.1.1.1,2.2.2.2";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            ProtectDomainList = ["protect.example.com"],
        };

        var cfg = GenerateConfig(context);

        var evaluateRules = cfg.dns.rules
            .Where(r => r.domain?.Contains("protect.example.com") == true && r.action == "evaluate")
            .ToList();
        var servers = evaluateRules.Select(r => r.server).OrderBy(s => s, StringComparer.Ordinal).ToList();
        await servers.SequenceEqual([$"{Global.SingboxDirectDNSTagPrefix}1", $"{Global.SingboxDirectDNSTagPrefix}2"])
            .Should().BeTrue();

        var respondRules = cfg.dns.rules
            .Where(r => r.action == "respond" && evaluateRules.Any(e => e.tag == r.match_response))
            .ToList();
        await respondRules.Should().HaveCount(2);
        await respondRules.All(r => (r.race == true) == parallelQuery).Should().BeTrue();
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(true, true)]
    public async Task Singbox_ShouldAddIPv6OnlyWhenEnabledAndAAAAAllowed(bool enableIPv6, bool blockAAAA)
    {
        var context = CoreConfigTestFactory.CreateFakeIpContext(ECoreType.sing_box, enableIPv6, blockAAAA);
        var config = GenerateConfig(context);
        var fakeDns = config.dns.servers.Single(server => server.type == "fakeip");

        await fakeDns.inet4_range.Should().BeEqualTo("198.18.0.0/15");
        await fakeDns.inet6_range.Should().BeEqualTo(enableIPv6 && !blockAAAA ? "2001:2::/48" : null);
    }

    [Test]
    public async Task GenerateClientConfigContent_BareIpv6DnsAddress_ShouldKeepAddressWithoutPort()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.SimpleDNSItem.DirectDNS = "2001:4860:4860::8888";
        config.SimpleDNSItem.RemoteDNS = "9.9.9.9";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");

        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        var directServer = cfg.dns?.servers.FirstOrDefault(s => s.tag == Global.SingboxDirectDNSTag);
        await directServer.Should().NotBeNull();
        await directServer!.server.Should().BeEqualTo("2001:4860:4860::8888");
        await directServer.server_port.Should().BeNull();
    }

    [Test]
    public async Task GenerateClientConfigContent_DnsLocalSuffix_ShouldUseDefaultDirectDialer()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.SimpleDNSItem.DirectDNS = "https+local://doh.pub/dns-query";
        config.SimpleDNSItem.RemoteDNS = "https+local://dns.google/dns-query,https://cloudflare-dns.com/dns-query";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);

        var cfg = GenerateConfig(context);

        var directServer = cfg.dns.servers.Single(s => s.tag == Global.SingboxDirectDNSTag);
        await directServer.type.Should().BeEqualTo("https");
        await directServer.server.Should().BeEqualTo("doh.pub");
        await directServer.detour.Should().BeNull();
        await directServer.domain_resolver.Should().BeEqualTo(Global.SingboxLocalDNSTag);

        var localRemoteServer = cfg.dns.servers.Single(s => s.tag == Global.SingboxRemoteDNSTag);
        await localRemoteServer.type.Should().BeEqualTo("https");
        await localRemoteServer.server.Should().BeEqualTo("dns.google");
        await localRemoteServer.detour.Should().BeNull();
        await localRemoteServer.domain_resolver.Should().BeEqualTo(Global.SingboxLocalDNSTag);

        var proxyRemoteServer = cfg.dns.servers.Single(s => s.tag == $"{Global.SingboxRemoteDNSTagPrefix}2");
        await proxyRemoteServer.type.Should().BeEqualTo("https");
        await proxyRemoteServer.server.Should().BeEqualTo("cloudflare-dns.com");
        await proxyRemoteServer.detour.Should().BeEqualTo(Global.ProxyTag);
        await proxyRemoteServer.domain_resolver.Should().BeEqualTo(Global.SingboxLocalDNSTag);
    }

    [Test]
    public async Task GenerateClientConfigContent_AddCommonHostsWithCustomHosts_ShouldNotMutateGlobalPredefinedHosts()
    {
        var originalDnsGoogle = Global.PredefinedHosts["dns.google"].ToList();
        var originalKeys = Global.PredefinedHosts.Keys.ToHashSet(StringComparer.Ordinal);
        var customHost = $"isolated-{Guid.NewGuid():N}.example.test";

        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.SimpleDNSItem.AddCommonHosts = true;
        config.SimpleDNSItem.Hosts = $"{customHost} 1.2.3.4\ndns.google 9.9.9.9";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        var hostsServer = cfg.dns?.servers.FirstOrDefault(s => s.tag == Global.SingboxHostsDNSTag);
        await hostsServer.Should().NotBeNull();
        await hostsServer!.predefined![customHost].SequenceEqual(["1.2.3.4"]).Should().BeTrue();
        await hostsServer.predefined["dns.google"].SequenceEqual(["9.9.9.9"]).Should().BeTrue();

        await Global.PredefinedHosts.ContainsKey(customHost).Should().BeFalse();
        await Global.PredefinedHosts["dns.google"].SequenceEqual(originalDnsGoogle).Should().BeTrue();
        await Global.PredefinedHosts.Keys.ToHashSet(StringComparer.Ordinal).SetEquals(originalKeys).Should().BeTrue();
    }

    [Test]
    [Arguments(null)]
    [Arguments("")]
    [Arguments(" , ")]
    public async Task GenerateClientConfigContent_EmptyDnsFields_ShouldFallBackToDefaults(string? dns)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.SimpleDNSItem.DirectDNS = dns;
        config.SimpleDNSItem.RemoteDNS = dns;
        config.SimpleDNSItem.BootstrapDNS = dns;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        var tags = cfg.dns?.servers?.Select(s => s.tag).ToList() ?? [];
        await tags.Should().Contain(Global.SingboxLocalDNSTag);
        await tags.Should().Contain(Global.SingboxDirectDNSTag);
        await tags.Should().Contain(Global.SingboxRemoteDNSTag);
        await tags.Should().Contain(cfg.dns!.final);
        await tags.Should().Contain(cfg.route.default_domain_resolver!.server);
    }

    [Test]
    [Arguments(true, false)]
    [Arguments(false, false)]
    [Arguments(true, true)]
    public async Task GenerateClientConfigContent_SelectiveFakeIp_ShouldSuppressSvcbHttpsOnProxyDomainsAndKeepRealDnsForDirectDomains(
        bool whitelistFinalProxy,
        bool globalBlockBinding)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.SimpleDNSItem.FakeIP = true;
        config.SimpleDNSItem.GlobalFakeIp = false; // Proxy domains only
        config.SimpleDNSItem.BlockBindingQuery = globalBlockBinding;
        config.SimpleDNSItem.DirectDNS = "223.5.5.5";
        config.SimpleDNSItem.RemoteDNS = "1.1.1.1";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var rulesList = new List<RulesItem>
        {
            new()
            {
                Enabled = true,
                OutboundTag = Global.ProxyTag,
                Domain = ["geosite:google"],
            },
            new()
            {
                Enabled = true,
                RuleType = ERuleType.Routing,
                OutboundTag = Global.DirectTag,
                Ip = ["geoip:cn"],
            },
            new()
            {
                Enabled = true,
                OutboundTag = Global.DirectTag,
                Domain = ["geosite:cn"],
            },
        };

        if (!whitelistFinalProxy)
        {
            rulesList.Add(new()
            {
                Enabled = true,
                RuleType = ERuleType.Routing,
                OutboundTag = Global.DirectTag,
                Ip = ["0.0.0.0/0"],
                Port = "0-65535",
                Network = "tcp,udp",
            });
        }

        var tempSrssDir = Path.Combine(Path.GetTempPath(), $"v2rayn-sel-fakeip-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempSrssDir);
        try
        {
            await File.WriteAllBytesAsync(Path.Combine(tempSrssDir, "geosite-gfw.srs"), [0x53, 0x52, 0x53, 0x01]);

            var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-sel-fakeip", "sel-fakeip");
            var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
            {
                LinuxTunOptions = new LinuxTunOptions { LocalSrssDir = tempSrssDir },
                RoutingItem = new RoutingItem
                {
                    Id = "r-selective-fakeip",
                    Remarks = "selective-fakeip",
                    DomainStrategy = Global.AsIs,
                    DomainStrategy4Singbox = string.Empty,
                    RuleSet = JsonUtils.Serialize(rulesList),
                },
            };

            var cfg = GenerateConfig(context);
            var dnsRules = cfg.dns.rules!;

            // 1. Explicit proxy domain rule (geosite-google): A/AAAA -> fake-ip, SVCB/HTTPS (64,65) -> predefined NOERROR before remote-dns
            var googleFakeIdx = dnsRules.FindIndex(r =>
                r.rule_set?.Contains("geosite-google") == true
                && r.server == Global.SingboxFakeDNSTag
                && r.query_type?.SequenceEqual([1, 28]) == true);
            var googleRemoteIdx = dnsRules.FindIndex(r =>
                r.rule_set?.Contains("geosite-google") == true
                && r.server == Global.SingboxRemoteDNSTag);
            await (googleFakeIdx >= 0 && googleRemoteIdx > googleFakeIdx).Should().BeTrue();

            var googleSvcbIdx = dnsRules.FindIndex(r =>
                r.rule_set?.Contains("geosite-google") == true
                && r.query_type?.SequenceEqual([64, 65]) == true
                && r.action == "predefined"
                && r.rcode == "NOERROR");
            if (globalBlockBinding)
            {
                await googleSvcbIdx.Should().BeEqualTo(-1);
            }
            else
            {
                await (googleSvcbIdx > googleFakeIdx && googleSvcbIdx < googleRemoteIdx).Should().BeTrue();
            }

            // 2. Direct domain rule (geosite-cn): real direct-dns only, never FakeIP and never per-rule SVCB/HTTPS block
            await dnsRules.Any(r => r.rule_set?.Contains("geosite-cn") == true && r.server == Global.SingboxFakeDNSTag).Should().BeFalse();
            await dnsRules.Any(r => r.rule_set?.Contains("geosite-cn") == true && r.action == "predefined").Should().BeFalse();
            await dnsRules.Any(r => r.rule_set?.Contains("geosite-cn") == true && r.server == Global.SingboxDirectDNSTag).Should().BeTrue();

            // 3. Unmatched fallback domains when final outbound is Proxy (!useDirectDns):
            //    (a) geosite-gfw local fast-path -> FakeIP (+ SVCB/HTTPS NOERROR)
            //    (b) generic evaluate(direct-dns, 250ms) -> match_response + geoip-cn -> respond real IP
            //    (c) catch-all FakeIP (+ SVCB/HTTPS NOERROR)
            var gfwFastFakeIdx = dnsRules.FindIndex(r =>
                r.rule_set?.Contains("geosite-gfw") == true
                && r.server == Global.SingboxFakeDNSTag
                && r.query_type?.SequenceEqual([1, 28]) == true);
            var probeEvalIdx = dnsRules.FindIndex(r =>
                r.action == "evaluate"
                && r.tag == "selective-fakeip-direct-probe"
                && r.server == Global.SingboxDirectDNSTag
                && r.timeout == "250ms"
                && r.query_type?.SequenceEqual([1, 28]) == true);
            var probeRespondIdx = dnsRules.FindIndex(r =>
                r.action == "respond"
                && r.match_response == "selective-fakeip-direct-probe"
                && r.rule_set?.Contains("geoip-cn") == true);
            var catchAllFakeIdx = dnsRules.FindIndex(r =>
                r.rule_set is null
                && r.domain is null
                && r.type is null
                && r.server == Global.SingboxFakeDNSTag
                && r.query_type?.SequenceEqual([1, 28]) == true);
            var catchAllSvcbIdx = dnsRules.FindIndex(r =>
                r.rule_set is null
                && r.domain is null
                && r.type is null
                && r.query_type?.SequenceEqual([64, 65]) == true
                && r.action == "predefined"
                && r.rcode == "NOERROR");

            if (whitelistFinalProxy)
            {
                await (gfwFastFakeIdx > googleRemoteIdx).Should().BeTrue();
                await (probeEvalIdx > gfwFastFakeIdx).Should().BeTrue();
                await (probeRespondIdx == probeEvalIdx + 1).Should().BeTrue();
                await (catchAllFakeIdx > probeRespondIdx).Should().BeTrue();
                await cfg.route.rule_set.Any(rs => rs.tag == "geoip-cn").Should().BeTrue();
                await cfg.route.rule_set.Any(rs => rs.tag == "geosite-gfw" && rs.type == "local").Should().BeTrue();
                if (!globalBlockBinding)
                {
                    await (catchAllSvcbIdx > catchAllFakeIdx).Should().BeTrue();
                }
            }
            else
            {
                await gfwFastFakeIdx.Should().BeEqualTo(-1);
                await probeEvalIdx.Should().BeEqualTo(-1);
                await probeRespondIdx.Should().BeEqualTo(-1);
                await catchAllFakeIdx.Should().BeEqualTo(-1);
                if (!globalBlockBinding)
                {
                    await catchAllSvcbIdx.Should().BeEqualTo(-1);
                }
            }
        }
        finally
        {
            if (Directory.Exists(tempSrssDir))
            {
                Directory.Delete(tempSrssDir, recursive: true);
            }
        }
    }

    [Test]
    [Arguments("1.2.3.4", "*. IN A 1.2.3.4", "")]
    [Arguments("2001:db8::1", "", "*. IN AAAA 2001:db8::1")]
    [Arguments("1.2.3.4 5.6.7.8 2001:db8::1", "*. IN A 1.2.3.4|*. IN A 5.6.7.8", "*. IN AAAA 2001:db8::1")]
    public async Task GenerateClientConfigContent_DomainHostIps_ShouldAnswerEachQueryTypeWithItsOwnIps(
        string ips, string answerA, string answerAaaa)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.SimpleDNSItem.Hosts = $"domain:example.test {ips}";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        var rules = cfg.dns!.rules!.Where(r => r.domain_suffix?.Contains("example.test") == true).ToList();
        await AnswerTo(1).Should().BeEqualTo(answerA);
        await AnswerTo(28).Should().BeEqualTo(answerAaaa);

        string AnswerTo(int queryType) =>
            string.Join("|", rules.First(r => r.query_type!.Contains(queryType)).answer ?? []);
    }
}
