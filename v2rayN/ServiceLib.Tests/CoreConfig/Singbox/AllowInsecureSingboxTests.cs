namespace ServiceLib.Tests.CoreConfig.Singbox;

[NotInParallel]
public class AllowInsecureSingboxTests : CoreConfigSingboxServiceTestsBase
{
    private static ProfileItem CreateTrojanTlsNode(string allowInsecure)
    {
        return new ProfileItem
        {
            IndexId = "trojan-1",
            ConfigType = EConfigType.Trojan,
            CoreType = ECoreType.sing_box,
            Remarks = "trojan-test",
            Address = "trojan.example.com",
            Port = 443,
            Password = "secret-password",
            Network = nameof(ETransport.raw),
            StreamSecurity = Global.StreamSecurity,
            Sni = "trojan.example.com",
            AllowInsecure = allowInsecure,
        };
    }

    [Test]
    public async Task Trojan_Singbox_ShouldInheritGlobalDefAllowInsecure_WhenNodeAllowInsecureIsEmpty()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        config.CoreBasicItem.DefAllowInsecure = true;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        try
        {
            var nodeInherit = CreateTrojanTlsNode(string.Empty);
            var cfgInherit = GenerateConfig(CoreConfigTestFactory.CreateContext(config, nodeInherit, ECoreType.sing_box));
            var proxyInherit = cfgInherit.outbounds.First(o => o.tag == Global.ProxyTag);
            await proxyInherit.tls!.insecure.Should().BeEqualTo(true);

            var nodeExplicitFalse = CreateTrojanTlsNode(Global.StringFalse);
            var cfgFalse = GenerateConfig(CoreConfigTestFactory.CreateContext(config, nodeExplicitFalse, ECoreType.sing_box));
            var proxyFalse = cfgFalse.outbounds.First(o => o.tag == Global.ProxyTag);
            await proxyFalse.tls!.insecure.Should().BeEqualTo(false);
        }
        finally
        {
            config.CoreBasicItem.DefAllowInsecure = false;
            CoreConfigTestFactory.BindAppManagerConfig(config);
        }
    }

    [Test]
    [Arguments("trojan://pass@trojan.example.com:443?security=tls&sni=trojan.example.com&allowInsecure=1#demo")]
    [Arguments("trojan://pass@trojan.example.com:443?security=tls&sni=trojan.example.com&allowInsecure=true#demo")]
    [Arguments("trojan://pass@trojan.example.com:443?security=tls&sni=trojan.example.com&insecure=true#demo")]
    [Arguments("trojan://pass@trojan.example.com:443?security=tls&sni=trojan.example.com&allow_insecure=1#demo")]
    public async Task TrojanFmt_Resolve_ShouldAcceptAllAllowInsecureVariants(string uri)
    {
        var resolved = FmtHandler.ResolveConfig(uri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {uri}, msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.Trojan);
        await resolved.GetAllowInsecure(false).Should().BeTrue();
    }

    [Test]
    public async Task VlessFmt_ShouldRoundTripAllowInsecure()
    {
        var resolved = FmtHandler.ResolveConfig(
            "vless://01234567-89ab-cdef-0123-456789abcdef@vless.example.com:443?encryption=none&security=tls&sni=vless.example.com&allowInsecure=1#vless",
            out var msg);

        await resolved.Should().NotBeNull().Because(msg);
        await resolved!.GetAllowInsecure(false).Should().BeTrue();

        var exported = FmtHandler.GetShareUri(resolved);
        await exported.Should().NotBeNull();
        await exported!.Contains("allowInsecure=1", StringComparison.Ordinal).Should().BeTrue();
    }

    [Test]
    [Arguments("vmess://01234567-89ab-cdef-0123-456789abcdef@vmess.example.com:443?encryption=auto&security=tls&sni=vmess.example.com&allowInsecure=1#vmess-std", EConfigType.VMess)]
    [Arguments("vmess://01234567-89ab-cdef-0123-456789abcdef@vmess.example.com:443?encryption=auto&security=tls&insecure=true#vmess-std2", EConfigType.VMess)]
    [Arguments("hy2://pass@hy2.example.com:443?sni=hy2.example.com&insecure=true#hy2-1", EConfigType.Hysteria2)]
    [Arguments("hysteria2://pass@hy2.example.com:443?sni=hy2.example.com&allowInsecure=1#hy2-2", EConfigType.Hysteria2)]
    [Arguments("tuic://01234567-89ab-cdef-0123-456789abcdef:pass@tuic.example.com:443?sni=tuic.example.com&allow_insecure=true#tuic-1", EConfigType.TUIC)]
    [Arguments("tuic://01234567-89ab-cdef-0123-456789abcdef:pass@tuic.example.com:443?sni=tuic.example.com&insecure=1#tuic-2", EConfigType.TUIC)]
    [Arguments("anytls://pass@anytls.example.com:443/?sni=anytls.example.com&insecure=true#anytls-1", EConfigType.Anytls)]
    [Arguments("anytls://pass@anytls.example.com:443/?sni=anytls.example.com&allowInsecure=1#anytls-2", EConfigType.Anytls)]
    public async Task AllTlsProtocols_Resolve_ShouldAcceptAllowInsecureVariants(string uri, EConfigType expectedType)
    {
        var resolved = FmtHandler.ResolveConfig(uri, out var msg);

        await resolved.Should().NotBeNull().Because($"uri: {uri}, msg: {msg}");
        await resolved!.ConfigType.Should().BeEqualTo(expectedType);
        await resolved.GetAllowInsecure(false).Should().BeTrue();
    }

    [Test]
    public async Task VmessJsonFmt_ShouldAcceptTrueStringForInsecure()
    {
        var vmessJson = JsonUtils.Serialize(new VmessQRCode
        {
            v = 2,
            ps = "vmess-json",
            add = "vmess.example.com",
            port = 443,
            id = "01234567-89ab-cdef-0123-456789abcdef",
            net = "tcp",
            tls = "tls",
            insecure = "true",
        });
        var uri = $"vmess://{Utils.Base64Encode(vmessJson)}";

        var resolved = FmtHandler.ResolveConfig(uri, out var msg);

        await resolved.Should().NotBeNull().Because(msg);
        await resolved!.ConfigType.Should().BeEqualTo(EConfigType.VMess);
        await resolved.GetAllowInsecure(false).Should().BeTrue();
    }

    [Test]
    public async Task CoreUrls_V2rayN_ShouldPointToForkRepository()
    {
        await Global.CoreUrls[ECoreType.v2rayN].Should().BeEqualTo("efojug/Insecure-v2rayN");
    }
}
