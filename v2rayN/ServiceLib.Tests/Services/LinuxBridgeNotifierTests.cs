using ServiceLib.Tests.CoreConfig;

namespace ServiceLib.Tests.Services;

public class LinuxBridgeNotifierTests
{
    [Test]
    public async Task NotifyMissingSocket_ShouldReturnFalseImmediatelyWithoutThrowing()
    {
        var missingPath = Path.Combine(Path.GetTempPath(), $"v2rayn-missing-{Guid.NewGuid():N}.sock");
        var record = new LinuxTunInstanceRecord(
            SessionId: LinuxBridgeNotifier.SessionId,
            InstanceId: "0123456789abcdef",
            Sequence: 1,
            TunInterfaceName: LinuxBridgeNotifier.DefaultTunInterfaceName,
            DualStack: true,
            IncludeInterface: ["lo", "br0"],
            SocketPath: missingPath);

        var startedSent = await LinuxBridgeNotifier.NotifyCandidateStartedAsync(record);
        var revokingSent = await LinuxBridgeNotifier.NotifyRevokingAsync(record);

        await startedSent.Should().BeFalse();
        await revokingSent.Should().BeFalse();
    }

    [Test]
    public async Task NotifyStreamUnixSocket_ShouldDeliverMonotonicNonSensitiveStartedAndRevokingEvents()
    {
        var socketPath = Path.Combine(Path.GetTempPath(), $"v2n-{Guid.NewGuid():N}"[..20] + ".sock");
        try
        {
            using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            listener.Bind(new UnixDomainSocketEndPoint(socketPath));
            listener.Listen(4);

            var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            config.TunModeItem.EnableTun = true;
            config.TunModeItem.EnableIPv6Address = true;
            config.TunModeItem.AutoRoute = true;
            config.TunModeItem.AutoRedirect = true;
            config.TunModeItem.IncludeInterface = ["lo", "br0"];

            var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.sing_box);
            var ctx1 = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box) with
            {
                IsLinux = true,
                IsWindows = false,
                IsTunEnabled = true,
                LinuxTunOptions = new LinuxTunOptions
                {
                    DualStack = true,
                    IncludeInterface = ["lo", "br0"],
                    BridgeNotifySocketPath = socketPath,
                },
            };

            var rec1 = LinuxBridgeNotifier.CreateRecordIfApplicable(ctx1, preContext: null)!;
            var rec2 = LinuxBridgeNotifier.CreateRecordIfApplicable(ctx1, preContext: null)!;

            await (rec2.Sequence > rec1.Sequence).Should().BeTrue();
            await rec2.InstanceId.Should().NotBeEqualTo(rec1.InstanceId);

            var accept1Task = AcceptAndReadLineAsync(listener);
            var sentStart = await LinuxBridgeNotifier.NotifyCandidateStartedAsync(rec1, TimeSpan.FromSeconds(2));
            var msg1Json = await accept1Task;

            await sentStart.Should().BeTrue();
            var doc1 = JsonNode.Parse(msg1Json)!.AsObject();
            await doc1["event"]!.GetValue<string>().Should().BeEqualTo(LinuxBridgeNotifier.EventCandidateStarted);
            await doc1["session_id"]!.GetValue<string>().Should().BeEqualTo(LinuxBridgeNotifier.SessionId);
            await doc1["instance_id"]!.GetValue<string>().Should().BeEqualTo(rec1.InstanceId);
            await doc1["sequence"]!.GetValue<long>().Should().BeEqualTo(rec1.Sequence);
            await doc1["tun_interface"]!.GetValue<string>().Should().BeEqualTo("singbox_tun");
            await doc1["dual_stack"]!.GetValue<bool>().Should().BeTrue();
            await msg1Json.Should().NotContain(node.Address);

            var accept2Task = AcceptAndReadLineAsync(listener);
            var sentRevoke = await LinuxBridgeNotifier.NotifyRevokingAsync(rec1, TimeSpan.FromSeconds(2));
            var msg2Json = await accept2Task;

            await sentRevoke.Should().BeTrue();
            var doc2 = JsonNode.Parse(msg2Json)!.AsObject();
            await doc2["event"]!.GetValue<string>().Should().BeEqualTo(LinuxBridgeNotifier.EventCandidateRevoking);
            await doc2["session_id"]!.GetValue<string>().Should().BeEqualTo(LinuxBridgeNotifier.SessionId);
            await doc2["instance_id"]!.GetValue<string>().Should().BeEqualTo(rec1.InstanceId);
            await doc2["sequence"]!.GetValue<long>().Should().BeEqualTo(rec1.Sequence);
            await (doc2["include_interface"] is null).Should().BeTrue();
        }
        finally
        {
            if (File.Exists(socketPath))
            {
                try { File.Delete(socketPath); } catch { }
            }
        }
    }

    [Test]
    public async Task PreMatchBypassTextDsl_ShouldRoundTripCleanly()
    {
        const string input = """
            # Game UDP stream from Windows LAN client
            udp|192.0.2.0/24,2001:db8:123::/48|30000|src=192.168.1.50/32
            # disabled: tcp|203.0.113.10/32|8443|src=192.168.1.50/32
            tcp,udp|198.51.100.10/32|27000-27010|direct
            """;

        var ok = LinuxTunValidator.TryParsePreMatchBypassText(input, out var items, out var err);
        await ok.Should().BeTrue().Because(err ?? string.Empty);
        await items!.Count.Should().BeEqualTo(3);
        await items[1].Enabled.Should().BeFalse();

        var formatted = LinuxTunValidator.FormatPreMatchBypassText(items);
        var ok2 = LinuxTunValidator.TryParsePreMatchBypassText(formatted, out var items2, out var err2);
        await ok2.Should().BeTrue().Because(err2 ?? string.Empty);
        await items2!.Count.Should().BeEqualTo(3);
        await items2[0].DirectFallback.Should().BeFalse();
        await items2[1].Enabled.Should().BeFalse();
        await items2[2].DirectFallback.Should().BeTrue();
    }

    private static async Task<string> AcceptAndReadLineAsync(Socket listener)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        using var accepted = await listener.AcceptAsync(cts.Token);
        using var ms = new MemoryStream();
        var buf = new byte[1024];
        while (true)
        {
            var read = await accepted.ReceiveAsync(buf, SocketFlags.None, cts.Token);
            if (read <= 0)
            {
                break;
            }
            ms.Write(buf, 0, read);
        }
        return Encoding.UTF8.GetString(ms.ToArray()).Trim();
    }
}
