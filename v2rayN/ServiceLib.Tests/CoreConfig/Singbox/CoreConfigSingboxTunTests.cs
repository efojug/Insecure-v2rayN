namespace ServiceLib.Tests.CoreConfig.Singbox;

public class CoreConfigSingboxTunTests : CoreConfigSingboxServiceTestsBase
{
    [Test]
    public async Task GenerateClientConfigContent_TunWithLoopbackPreSocks_ShouldKeepMixedInbound()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box);
        node.Address = Global.Loopback;
        node.Port = 1080;
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsTunEnabled = true,
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        await cfg.inbounds.Should().Contain(i =>
            i.type == nameof(EInboundProtocol.mixed)
            && i.listen == Global.Loopback
            && i.listen_port == AppManager.Instance.GetLocalPort(EInboundProtocol.socks));
        await cfg.inbounds.Should().Contain(i => i.type == "tun");
    }

    [Test]
    [Arguments(null)]
    [Arguments("Default")]
    public async Task GenerateClientConfigContent_TunDnsModeDefault_ShouldNotIncludeDnsMode(string? dnsMode)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        config.TunModeItem.DnsMode = dnsMode;
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsTunEnabled = true,
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        await result.Data!.ToString().Should().NotContain("\"dns_mode\"");
    }

    [Test]
    public async Task GenerateClientConfigContent_TunDnsModeDisabled_ShouldIncludeDnsMode()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        config.TunModeItem.DnsMode = "disabled";
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsTunEnabled = true,
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        var tun = cfg.inbounds.First(i => i.type == "tun");
        await tun.dns_mode.Should().BeEqualTo("disabled");
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task GenerateClientConfigContent_TunDnsModeDisabled_ShouldNotIncludeGlobalDnsHijackRule(bool sniffingEnabled)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        config.TunModeItem.DnsMode = "disabled";
        config.Inbound.First().SniffingEnabled = sniffingEnabled;
        CoreConfigTestFactory.BindAppManagerConfig(config);
        var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsTunEnabled = true,
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        await cfg.route.rules.Any(
            r => r.action == "hijack-dns" && r.process_path == null).Should().BeFalse();
    }

    [Test]
    public async Task GenerateClientConfigContent_TunEnabled_ShouldKeepEmbeddedTunRules()
    {
        // The embedded tun rules reject local-network noise (NetBIOS/mDNS, multicast).
        // They are deserialized into List<Rule4Sbox>, so a schema mismatch in the
        // embedded template makes JsonUtils.Deserialize return null and silently
        // drops every one of them.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsTunEnabled = true,
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;

        await cfg.route.rules.Should().Contain(
            r => r.action == "reject"
                && r.network != null && r.network.Contains("udp")
                && r.port != null && r.port.Contains(5353),
            "the embedded tun rules must reject mDNS/NetBIOS noise");
        await cfg.route.rules.Should().Contain(
            r => r.action == "reject"
                && r.ip_cidr != null && r.ip_cidr.Contains("224.0.0.0/3"),
            "the embedded tun rules must reject multicast traffic");
    }

    [Test]
    public async Task GenerateClientConfigContent_TunEnabled_ShouldRejectTrafficToTunOwnAddresses()
    {
        // Regression test: traffic addressed to the TUN interface's own addresses must
        // never reach an outbound. auto_route hijacks the default route, so `direct`
        // writes such a packet straight back into the TUN, which routes it to the
        // outbound again - an infinite loop that pins a CPU core. Observed in the wild
        // with WebRTC ICE connectivity checks against the TUN's own fc00::/7 ULA
        // address, sustaining ~8k packets/s out of the TUN interface.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        config.TunModeItem.EnableIPv6Address = true;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsTunEnabled = true,
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        var tun = cfg.inbounds.First(i => i.type == "tun");
        //tun.address.Should().NotBeNullOrEmpty();
        await tun.address.Should().NotBeNull();
        await tun.address.Should().NotBeEmpty();

        foreach (var address in tun.address!)
        {
            var self = IPAddress.Parse(address.Split('/').First());
            var hostBits = self.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
            var expected = $"{self}/{hostBits}";
            await cfg.route.rules.Should().Contain(
                r => r.action == "reject" && r.ip_cidr != null && r.ip_cidr.Contains(expected),
                $"traffic to the TUN's own address '{address}' must be rejected, not routed");
        }

        // The match has to stay on the addresses themselves. sing-tun derives the TUN's DNS
        // entry from the address right after the interface's own, and every prefix offered
        // here leaves room for it, so a prefix match would drop system name lookups too.
        var dropRule = cfg.route.rules.First(r =>
            r.action == "reject" && r.method == "drop" && r.ip_cidr?.Count > 0);
        //dropRule.ip_cidr!.Should().OnlyContain(c =>
        //    c.EndsWith("/32", StringComparison.Ordinal) || c.EndsWith("/128", StringComparison.Ordinal));
        await dropRule.ip_cidr.Should().All(c => c.EndsWith("/32", StringComparison.Ordinal) || c.EndsWith("/128", StringComparison.Ordinal));
    }

    [Test]
    public async Task GenerateClientConfigContent_TunSystemStackWithIpv6_ShouldUsePrefixWithPeerAddress()
    {
        // Regression test for #9820: sing-box fails with "need one more IPv6 address in
        // first prefix for system stack" when the TUN inbound uses a /128 IPv6 prefix.
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        // config.TunModeItem.Stack = "system";
        config.TunModeItem.EnableIPv6Address = true;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsTunEnabled = true,
        };

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        var tun = cfg.inbounds.First(i => i.type == "tun");

        await tun.address.Should().NotBeNull();
        await tun.address.Should().NotBeEmpty();
        foreach (var address in tun.address!)
        {
            var prefixLength = int.Parse(address[(address.LastIndexOf('/') + 1)..]);
            var isIpv6 = address.Contains(':');
            await prefixLength.Should().BeLessThanOrEqualTo(isIpv6 ? 126 : 30,
                $"'{address}' must leave room for the peer address the system stack derives");
        }
    }

    [Test]
    public async Task GenerateClientConfigContent_LinuxAutoRedirectEnabled_ShouldEmitSingleDualStackTunWithInterfacesAndMacs()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        config.TunModeItem.AutoRoute = true;
        config.TunModeItem.AutoRedirect = true;
        config.TunModeItem.Mtu = 1500;
        config.TunModeItem.DnsMode = "hijack";
        config.TunModeItem.EnableIPv6Address = true;
        config.TunModeItem.IncludeInterface = [" lo ", "br0", "lo"];
        config.TunModeItem.IncludeMacAddress = ["02-00-00-00-00-01", "02:00:00:00:00:01"];
        config.TunModeItem.RouteExcludeAddress = ["192.168.1.0/24", "fe80::/10"];
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);
        var baseContext = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsLinux = true,
            IsWindows = false,
            IsMacOS = false,
            IsTunEnabled = true,
        };
        var validator = NodeValidatorResult.Empty();
        var context = LinuxTunValidator.ValidateAndBuildSnapshot(
            baseContext,
            validator,
            hasIndependentPreCore: false,
            singboxVersionOverride: new Version(1, 14, 11));

        await validator.Success.Should().BeTrue();
        await context.LinuxTunOptions.Should().NotBeNull();

        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();
        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");

        var cfg = JsonUtils.Deserialize<SingboxConfig>(result.Data!.ToString())!;
        await cfg.inbounds.Count(i => i.type == "tun").Should().BeEqualTo(1);
        await cfg.inbounds.Should().Contain(i => i.type == nameof(EInboundProtocol.mixed));

        var tun = cfg.inbounds.Single(i => i.type == "tun");
        await tun.interface_name.Should().BeEqualTo("singbox_tun");
        await tun.auto_route.Should().BeEqualTo(true);
        await tun.auto_redirect.Should().BeEqualTo(true);
        await tun.address!.Count.Should().BeEqualTo(2);
        await tun.include_interface!.SequenceEqual(["lo", "br0"]).Should().BeTrue();
        await tun.include_mac_address!.SequenceEqual(["02:00:00:00:00:01"]).Should().BeTrue();
        await cfg.route.auto_detect_interface.Should().BeEqualTo(true);
        await cfg.outbounds.Should().Contain(o => o.tag == Global.ProxyTag);
    }

    [Test]
    public async Task GenerateClientConfigContent_LinuxAutoRedirectWithEmptyMacList_ShouldOmitMacFilter()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        config.TunModeItem.AutoRoute = true;
        config.TunModeItem.AutoRedirect = true;
        config.TunModeItem.IncludeInterface = ["lo", "br0"];
        config.TunModeItem.IncludeMacAddress = [];
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);
        var baseContext = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsLinux = true,
            IsWindows = false,
            IsMacOS = false,
            IsTunEnabled = true,
        };
        var validator = NodeValidatorResult.Empty();
        var context = LinuxTunValidator.ValidateAndBuildSnapshot(
            baseContext,
            validator,
            hasIndependentPreCore: false,
            singboxVersionOverride: new Version(1, 13, 9));

        await validator.Success.Should().BeTrue();
        var result = new CoreConfigSingboxService(context).GenerateClientConfigContent();
        await result.Success.Should().BeTrue();
        var json = result.Data!.ToString()!;
        await json.Should().Contain("\"auto_redirect\": true");
        await json.Should().NotContain("\"include_mac_address\"");
    }

    [Test]
    public async Task GenerateClientConfigContent_AutoRedirectGuards_DefaultOffNonLinuxNonTunAndPreCore_ShouldNotEmitAutoRedirect()
    {
        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);

        // 1. Default off on Linux
        var cfgDefault = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        cfgDefault.TunModeItem.EnableTun = true;
        CoreConfigTestFactory.BindAppManagerConfig(cfgDefault);
        var v1 = NodeValidatorResult.Empty();
        var ctxDefault = LinuxTunValidator.ValidateAndBuildSnapshot(
            CoreConfigTestFactory.CreateContext(cfgDefault, node, ECoreType.sing_box) with { IsLinux = true, IsWindows = false, IsTunEnabled = true },
            v1,
            hasIndependentPreCore: false);
        await ctxDefault.LinuxTunOptions.Should().BeNull();
        var jsonDefault = new CoreConfigSingboxService(ctxDefault).GenerateClientConfigContent().Data!.ToString()!;
        await jsonDefault.Should().NotContain("\"auto_redirect\"");

        // 2. Non-Linux (Windows) with AutoRedirect=true
        var cfgWin = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        cfgWin.TunModeItem.EnableTun = true;
        cfgWin.TunModeItem.AutoRedirect = true;
        cfgWin.TunModeItem.IncludeInterface = ["lo", "br0"];
        CoreConfigTestFactory.BindAppManagerConfig(cfgWin);
        var v2 = NodeValidatorResult.Empty();
        var ctxWin = LinuxTunValidator.ValidateAndBuildSnapshot(
            CoreConfigTestFactory.CreateContext(cfgWin, node, ECoreType.sing_box) with { IsLinux = false, IsWindows = true, IsTunEnabled = true },
            v2,
            hasIndependentPreCore: false);
        await ctxWin.LinuxTunOptions.Should().BeNull();
        var jsonWin = new CoreConfigSingboxService(ctxWin).GenerateClientConfigContent().Data!.ToString()!;
        await jsonWin.Should().NotContain("\"auto_redirect\"");

        // 3. Non-TUN on Linux with AutoRedirect=true
        var cfgNoTun = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        cfgNoTun.TunModeItem.EnableTun = false;
        cfgNoTun.TunModeItem.AutoRedirect = true;
        var v3 = NodeValidatorResult.Empty();
        var ctxNoTun = LinuxTunValidator.ValidateAndBuildSnapshot(
            CoreConfigTestFactory.CreateContext(cfgNoTun, node, ECoreType.sing_box) with { IsLinux = true, IsWindows = false, IsTunEnabled = false },
            v3,
            hasIndependentPreCore: false);
        await ctxNoTun.LinuxTunOptions.Should().BeNull();

        // 4. Independent pre-socks core active (e.g. Xray main core + sing-box TUN helper)
        var v4 = NodeValidatorResult.Empty();
        var ctxPre = LinuxTunValidator.ValidateAndBuildSnapshot(
            CoreConfigTestFactory.CreateContext(cfgWin, node, ECoreType.sing_box) with { IsLinux = true, IsWindows = false, IsTunEnabled = true },
            v4,
            hasIndependentPreCore: true);
        await ctxPre.LinuxTunOptions.Should().BeNull();
        await v4.Warnings.Should().NotBeEmpty();
    }

    [Test]
    [Arguments(false, "lo,br0", "02:00:00:00:00:01", "1.14.11")] // auto_route disabled
    [Arguments(true, "lo,br0", "01:00:5e:00:00:01", "1.14.11")]  // multicast MAC
    [Arguments(true, "lo,br0", "ff:ff:ff:ff:ff:ff", "1.14.11")]  // broadcast MAC
    [Arguments(true, "lo,br0", "00:00:00:00:00:00", "1.14.11")]  // all-zero MAC
    [Arguments(true, "lo,br0", "02:00:00:01", "1.14.11")]        // short MAC
    [Arguments(true, "lo,br0", "02:00:00:00:00:01", "1.13.9")]   // sing-box < 1.14 with MAC filter
    [Arguments(true, "bad/if0", "", "1.14.11")]                  // invalid Linux interface name
    public async Task ValidateAndBuildSnapshot_InvalidAutoRedirectSettings_ShouldReportErrorAndKeepSnapshotNull(
        bool autoRoute,
        string interfacesCsv,
        string macsCsv,
        string singboxVer)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        config.TunModeItem.AutoRoute = autoRoute;
        config.TunModeItem.AutoRedirect = true;
        config.TunModeItem.IncludeInterface = LinuxTunValidator.SplitTokens(interfacesCsv);
        config.TunModeItem.IncludeMacAddress = LinuxTunValidator.SplitTokens(macsCsv);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);
        var baseContext = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsLinux = true,
            IsWindows = false,
            IsMacOS = false,
            IsTunEnabled = true,
        };
        var validator = NodeValidatorResult.Empty();
        var updated = LinuxTunValidator.ValidateAndBuildSnapshot(
            baseContext,
            validator,
            hasIndependentPreCore: false,
            singboxVersionOverride: Version.Parse(singboxVer));

        await validator.Success.Should().BeFalse();
        await updated.LinuxTunOptions.Should().BeNull();
    }

    [Test]
    public async Task GenerateClientConfigContent_LinuxAutoRedirectWithFullTunTemplateAndMarkConflict_ShouldRespectTemplateAndBlockConflicts()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        config.TunModeItem.AutoRoute = true;
        config.TunModeItem.AutoRedirect = true;
        config.TunModeItem.IncludeInterface = ["lo", "br0"];
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);

        // 1. Non-empty Full TUN template without mark conflict -> respected with warning
        var tplContext = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsLinux = true,
            IsWindows = false,
            IsTunEnabled = true,
            FullConfigTemplate = new FullConfigTemplateItem
            {
                Enabled = true,
                TunConfig = """{"inbounds":[{"type":"tun","tag":"custom_tpl_tun"}],"outbounds":[],"route":{"rules":[]}}""",
            },
        };
        var tplValidator = NodeValidatorResult.Empty();
        var resolvedTplCtx = LinuxTunValidator.ValidateAndBuildSnapshot(tplContext, tplValidator, hasIndependentPreCore: false);
        await tplValidator.Success.Should().BeTrue();
        await tplValidator.Warnings.Should().NotBeEmpty();
        await resolvedTplCtx.LinuxTunOptions.Should().BeNull();

        var tplResult = new CoreConfigSingboxService(resolvedTplCtx).GenerateClientConfigContent();
        await tplResult.Success.Should().BeTrue();
        var tplJson = tplResult.Data!.ToString()!;
        await tplJson.Should().Contain("\"custom_tpl_tun\"");
        await tplJson.Should().NotContain("\"auto_redirect\"");

        // 2. Conflict with route.default_mark in template -> hard error
        var markTplContext = tplContext with
        {
            FullConfigTemplate = new FullConfigTemplateItem
            {
                Enabled = true,
                TunConfig = """{"inbounds":[{"type":"tun","tag":"tun"}],"outbounds":[],"route":{"default_mark":666,"rules":[]}}""",
            },
        };
        var markTplValidator = NodeValidatorResult.Empty();
        _ = LinuxTunValidator.ValidateAndBuildSnapshot(markTplContext, markTplValidator, hasIndependentPreCore: false);
        await markTplValidator.Success.Should().BeFalse();

        // 3. Conflict with outbound routing_mark in custom outbound -> hard error
        var customOutboundCtx = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsLinux = true,
            IsWindows = false,
            IsTunEnabled = true,
            CustomOutboundContent = new Dictionary<string, string>
            {
                ["custom-1"] = """{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":1080,"routing_mark":255}""",
            },
        };
        var customMarkValidator = NodeValidatorResult.Empty();
        _ = LinuxTunValidator.ValidateAndBuildSnapshot(customOutboundCtx, customMarkValidator, hasIndependentPreCore: false);
        await customMarkValidator.Success.Should().BeFalse();

        // 4. Malformed Full TUN template ("{" or "[]") must fail with Success=false and Data=null (never Success=true!)
        foreach (var brokenTpl in new[] { "{", "[]" })
        {
            var brokenTplCtx = tplContext with
            {
                FullConfigTemplate = new FullConfigTemplateItem
                {
                    Enabled = true,
                    TunConfig = brokenTpl,
                },
            };
            var genResult = new CoreConfigSingboxService(brokenTplCtx).GenerateClientConfigContent();
            await genResult.Success.Should().BeFalse().Because($"broken template '{brokenTpl}' must not return Success=true");
            await (genResult.Data is null).Should().BeTrue();
        }
    }

    [Test]
    public async Task ValidateAndBuildSnapshot_SingleThreadedUiSyncContextAndSnapshotImmutability_ShouldNotDeadlockOrDrift()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.TunModeItem.EnableTun = true;
        config.TunModeItem.AutoRoute = true;
        config.TunModeItem.AutoRedirect = true;
        config.TunModeItem.EnableIPv6Address = true;
        config.TunModeItem.IncludeInterface = ["lo", "br0"];
        config.TunModeItem.IncludeMacAddress = ["02:00:00:00:00:01"];

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);
        var baseContext = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
        {
            IsLinux = true,
            IsWindows = false,
            IsTunEnabled = true,
            CoreVersion = new SemanticVersion(1, 14, 11),
        };

        // 1. Run synchronously inside a strict single-threaded SynchronizationContext WITHOUT singboxVersionOverride
        CoreConfigContext? validatedCtx = null;
        var validator = NodeValidatorResult.Empty();
        var threadTask = Task.Run(() =>
        {
            var prevCtx = SynchronizationContext.Current;
            var singleThreadCtx = new BlockingTrapSynchronizationContext();
            SynchronizationContext.SetSynchronizationContext(singleThreadCtx);
            try
            {
                validatedCtx = LinuxTunValidator.ValidateAndBuildSnapshot(
                    baseContext,
                    validator,
                    hasIndependentPreCore: false);
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(prevCtx);
            }
        });

        var completedInTime = await Task.WhenAny(threadTask, Task.Delay(TimeSpan.FromSeconds(2))) == threadTask;
        await completedInTime.Should().BeTrue().Because("ValidateAndBuildSnapshot must never deadlock a single-threaded UI SynchronizationContext");
        await threadTask;
        await validator.Success.Should().BeTrue();
        await validatedCtx.Should().NotBeNull();

        // 2. Mutate original Config AFTER validation; generated config and bridge notification record must remain unchanged
        config.TunModeItem.AutoRoute = false;
        config.TunModeItem.EnableIPv6Address = false;
        config.TunModeItem.IncludeInterface.Clear();

        var gen = new CoreConfigSingboxService(validatedCtx!).GenerateClientConfigContent();
        await gen.Success.Should().BeTrue();
        await LinuxTunValidator.VerifyFinalLinuxTunCandidateJson(gen.Data!.ToString(), validatedCtx!.LinuxTunOptions!, out var verifyErr)
            .Should().BeTrue().Because(verifyErr ?? string.Empty);

        var notifyRecord = LinuxBridgeNotifier.CreateRecordIfApplicable(validatedCtx!, preContext: null)!;
        await notifyRecord.DualStack.Should().BeTrue();
        await notifyRecord.IncludeInterface!.SequenceEqual(["lo", "br0"]).Should().BeTrue();

        // 3. sing-box 1.12.9 without MAC must still reject action=bypass (< 1.13)
        var oldBypassCfg = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        oldBypassCfg.TunModeItem.EnableTun = true;
        oldBypassCfg.TunModeItem.AutoRoute = true;
        oldBypassCfg.TunModeItem.AutoRedirect = true;
        oldBypassCfg.TunModeItem.PreMatchBypassRules =
        [
            new TunPreMatchBypassItem
            {
                Enabled = true,
                Network = ["udp"],
                IpCidr = ["198.51.100.0/24"],
                Port = [27000],
            }
        ];
        var oldBypassValidator = NodeValidatorResult.Empty();
        _ = LinuxTunValidator.ValidateAndBuildSnapshot(
            baseContext with { AppConfig = oldBypassCfg, CoreVersion = new SemanticVersion(1, 12, 9) },
            oldBypassValidator,
            hasIndependentPreCore: false);
        await oldBypassValidator.Success.Should().BeFalse();

        // 4. DualStack=true with two IPv4 addresses (missing IPv6) must fail both snapshot validation AND candidate JSON verification
        var fakeDualStackCfg = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        fakeDualStackCfg.TunModeItem.EnableTun = true;
        fakeDualStackCfg.TunModeItem.AutoRoute = true;
        fakeDualStackCfg.TunModeItem.AutoRedirect = true;
        fakeDualStackCfg.TunModeItem.EnableIPv6Address = true;
        fakeDualStackCfg.TunModeItem.IPv4Address = "172.18.0.1/30";
        fakeDualStackCfg.TunModeItem.IPv6Address = "172.19.0.1/30";
        var fakeDualValidator = NodeValidatorResult.Empty();
        _ = LinuxTunValidator.ValidateAndBuildSnapshot(
            baseContext with { AppConfig = fakeDualStackCfg },
            fakeDualValidator,
            hasIndependentPreCore: false);
        await fakeDualValidator.Success.Should().BeFalse();

        const string twoIpv4TunJson = """
            {
              "inbounds": [
                {
                  "type": "tun",
                  "interface_name": "singbox_tun",
                  "address": ["172.18.0.1/30", "172.19.0.1/30"],
                  "auto_route": true,
                  "auto_redirect": true,
                  "include_interface": ["lo", "br0"],
                  "include_mac_address": ["02:00:00:00:00:01"]
                }
              ],
              "outbounds": [],
              "route": { "rules": [] }
            }
            """;
        await LinuxTunValidator.VerifyFinalLinuxTunCandidateJson(twoIpv4TunJson, validatedCtx!.LinuxTunOptions!, out _)
            .Should().BeFalse();

        // 5. Drift in include_interface or include_mac_address in final JSON must also be rejected
        var driftedJson = JsonNode.Parse(gen.Data!.ToString()!)!.AsObject();
        var tunNode = driftedJson["inbounds"]!.AsArray().OfType<JsonObject>().Single(i => i["type"]?.GetValue<string>() == "tun");
        tunNode["include_interface"] = new JsonArray("eth9");
        await LinuxTunValidator.VerifyFinalLinuxTunCandidateJson(driftedJson.ToJsonString(), validatedCtx.LinuxTunOptions!, out _)
            .Should().BeFalse();
    }

    private sealed class BlockingTrapSynchronizationContext : SynchronizationContext
    {
        private readonly int _ownerThreadId = Environment.CurrentManagedThreadId;

        public override void Post(SendOrPostCallback d, object? state)
        {
            // Simulate a blocked single-threaded UI loop: if the owner thread is blocked waiting on .GetResult(),
            // posted continuations cannot run on the UI thread until the blocking call returns.
            if (Environment.CurrentManagedThreadId == _ownerThreadId)
            {
                d(state);
            }
            // Intentionally do not execute cross-thread Post callbacks while the UI thread is synchronously blocked.
        }
    }
}
