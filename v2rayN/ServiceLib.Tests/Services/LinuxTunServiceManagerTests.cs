namespace ServiceLib.Tests.Services;

public class LinuxTunServiceManagerTests
{
    [Test]
    public async Task IsUidInAuthorizedGroup_ShouldAllowRootAndV2raynGroupMembersOnly()
    {
        const string passwd = """
            root:x:0:0:root:/root:/bin/bash
            efojug:x:1000:1000:efojug:/home/efojug:/bin/bash
            primarygrp:x:1001:991:primarygrp:/home/primarygrp:/bin/bash
            intruder:x:1002:1002:intruder:/home/intruder:/bin/bash
            """;

        const string group = """
            root:x:0:
            sudo:x:27:efojug
            v2rayn:x:991:efojug
            intruder:x:1002:
            """;

        await LinuxTunServiceManager.IsUidInAuthorizedGroup(0, passwd, group).Should().BeTrue();
        await LinuxTunServiceManager.IsUidInAuthorizedGroup(1000, passwd, group).Should().BeTrue();
        await LinuxTunServiceManager.IsUidInAuthorizedGroup(1001, passwd, group).Should().BeTrue();
        await LinuxTunServiceManager.IsUidInAuthorizedGroup(1002, passwd, group).Should().BeFalse();
        await LinuxTunServiceManager.IsUidInAuthorizedGroup(9999, passwd, group).Should().BeFalse();
    }

    [Test]
    public async Task SanitizeCoreConfigForSandbox_ShouldRelocateWritablePathsAndResolveRelativeLocalRulesets()
    {
        var stateDir = Path.Combine(Path.GetTempPath(), "v2n-tun-state-test");
        var clientWorkDir = Path.Combine(Path.GetTempPath(), "v2n-client-binconfigs");

        const string rawJson = """
            {
              "log": {
                "level": "info",
                "output": "/home/efojug/.local/share/v2rayN/guiLogs/sbox_2026-12-30.txt"
              },
              "experimental": {
                "cache_file": {
                  "enabled": true,
                  "path": "/home/efojug/.local/share/v2rayN/bin/cache.db"
                }
              },
              "route": {
                "rule_set": [
                  {
                    "tag": "geoip-cn",
                    "type": "local",
                    "format": "binary",
                    "path": "/home/efojug/.local/share/v2rayN/bin/srss/geoip-cn.srs"
                  },
                  {
                    "tag": "rel-local",
                    "type": "local",
                    "format": "source",
                    "path": "custom-ip.json"
                  }
                ]
              }
            }
            """;

        try
        {
            var sanitized = LinuxTunServiceManager.SanitizeCoreConfigForSandbox(
                nameof(ECoreType.sing_box),
                rawJson,
                stateDir,
                clientWorkDir);

            var root = JsonNode.Parse(sanitized)!.AsObject();
            var cachePath = root["experimental"]!["cache_file"]!["path"]!.GetValue<string>();
            var logOutput = root["log"]!["output"]!.GetValue<string>();
            var ruleSets = root["route"]!["rule_set"]!.AsArray();

            await cachePath.Should().BeEqualTo(Path.Combine(stateDir, "cache.db"));
            await logOutput.Should().BeEqualTo(Path.Combine(stateDir, "logs", "sbox_2026-12-30.txt"));
            await ruleSets[0]!["path"]!.GetValue<string>().Should().BeEqualTo("/home/efojug/.local/share/v2rayN/bin/srss/geoip-cn.srs");
            await ruleSets[1]!["path"]!.GetValue<string>().Should().BeEqualTo(Path.GetFullPath(Path.Combine(clientWorkDir, "custom-ip.json")));
        }
        finally
        {
            if (Directory.Exists(stateDir))
            {
                Directory.Delete(stateDir, recursive: true);
            }
        }
    }

    [Test]
    public async Task GenerateSystemdUnitContent_ShouldEnforceCapabilityBoundingAndReadOnlyFilesystemSandbox()
    {
        var unit = LinuxTunServiceManager.GenerateSystemdUnitContent("/opt/v2rayN/v2rayN");

        await unit.Should().Contain("ExecStart=/opt/v2rayN/v2rayN --tun-helper-daemon");
        await unit.Should().Contain("Group=v2rayn");
        await unit.Should().Contain("CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH CAP_SYS_PTRACE");
        await unit.Should().NotContain("CAP_SYS_ADMIN");
        await unit.Should().NotContain("CAP_DAC_OVERRIDE");
        await unit.Should().Contain("NoNewPrivileges=yes");
        await unit.Should().Contain("ProtectSystem=strict");
        await unit.Should().Contain("ProtectHome=read-only");
    }

    [Test]
    public async Task LinuxTunHelperServer_EndToEndUnixSocket_ShouldEnforceAuthStreamLogsAndTeardownOnDisconnect()
    {
        var rootTemp = Path.Combine(Path.GetTempPath(), $"v2n-tun-{Guid.NewGuid():N}"[..18]);
        var runtimeDir = Path.Combine(rootTemp, "run");
        var stateDir = Path.Combine(rootTemp, "state");
        var trustedBaseDir = Path.Combine(rootTemp, "opt");
        var singboxDir = Path.Combine(trustedBaseDir, "bin", "sing_box");
        var socketPath = Path.Combine(runtimeDir, "control.sock");
        Directory.CreateDirectory(singboxDir);

        try
        {
            // Create a cross-platform mock sing-box binary/script inside trustedBaseDir/bin/sing_box/
            var singboxExe = Path.Combine(singboxDir, Utils.GetExeName("sing-box"));
            if (OperatingSystem.IsWindows())
            {
                // Copy cmd.exe? No — write a tiny self-contained .cmd? ProcessStartInfo with UseShellExecute=false can run .cmd on Windows,
                // or copy cmd.exe directly to sing-box.exe? No, cmd.exe requires arguments "/c ...".
                // Skip live child spawn on Windows (verified natively on Ubuntu Linux CI & Linux hosts) while still testing real Unix socket auth & ping on Windows!
                await File.WriteAllBytesAsync(singboxExe, [0x4D, 0x5A]);
            }
            else
            {
                await File.WriteAllTextAsync(singboxExe, """
                    #!/usr/bin/env bash
                    echo "SINGBOX_HELPER_READY cfg=$3"
                    trap 'exit 0' TERM INT
                    while true; do sleep 0.1; done
                    """);
                File.SetUnixFileMode(singboxExe, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            var allowPeers = false;
            using var serverCts = new CancellationTokenSource();
            await using var server = new LinuxTunHelperServer(
                socketPath: socketPath,
                runtimeDir: runtimeDir,
                stateDir: stateDir,
                trustedBaseDir: trustedBaseDir,
                enforceRootBinaryOwnership: false,
                peerAuthorizer: _ => allowPeers ? (true, null) : (false, "not in v2rayn group"));

            var serverTask = Task.Run(() => server.RunAsync(serverCts.Token));

            // Wait for socket bind
            var sw = Stopwatch.StartNew();
            while (!File.Exists(socketPath) && sw.Elapsed < TimeSpan.FromSeconds(2))
            {
                await Task.Delay(20);
            }
            await File.Exists(socketPath).Should().BeTrue();

            // 1. Unauthorized client must be rejected immediately
            var unauthOk = LinuxTunServiceManager.TryPingOnce(socketPath, out var unauthErr);
            await unauthOk.Should().BeFalse();
            await (unauthErr ?? string.Empty).Should().Contain("permission denied");

            // 2. Authorized client must pass ping readiness check
            allowPeers = true;
            await LinuxTunServiceManager.IsTunServiceReady(socketPath, retryWindowMs: 500).Should().BeTrue();

            // 3. On Linux, verify full process spawn, log streaming, config staging, and automatic teardown on StopAsync / disconnect
            if (!OperatingSystem.IsWindows())
            {
                var configPath = Utils.GetBinConfigPath($"tun-helper-test-{Guid.NewGuid():N}.json");
                await File.WriteAllTextAsync(configPath, """{"log":{"level":"info"},"experimental":{"cache_file":{"enabled":true,"path":"/home/u/cache.db"}}}""");

                try
                {
                    var logs = new ConcurrentQueue<string>();
                    var coreInfo = CoreInfoManager.Instance.GetCoreInfo(ECoreType.sing_box)!;
                    using var remoteProc = await LinuxTunServiceManager.StartCoreViaServiceAsync(
                        coreInfo,
                        configPath,
                        displayLog: true,
                        updateFunc: (_, msg) =>
                        {
                            logs.Enqueue(msg);
                            return Task.CompletedTask;
                        },
                        socketPathOverride: socketPath);

                    await remoteProc.Should().NotBeNull();
                    await remoteProc!.HasExited.Should().BeFalse();
                    await (remoteProc.Id > 0).Should().BeTrue();
                    var spawnedPid = remoteProc.Id;

                    var logWait = Stopwatch.StartNew();
                    while (logs.IsEmpty && logWait.Elapsed < TimeSpan.FromSeconds(2))
                    {
                        await Task.Delay(25);
                    }
                    await string.Concat(logs).Should().Contain("SINGBOX_HELPER_READY");
                    await File.Exists(Path.Combine(runtimeDir, "active-config.json")).Should().BeTrue();

                    await remoteProc.StopAsync();
                    await remoteProc.HasExited.Should().BeTrue();

                    var exitWait = Stopwatch.StartNew();
                    var stillAlive = true;
                    while (exitWait.Elapsed < TimeSpan.FromSeconds(2))
                    {
                        try
                        {
                            using var p = Process.GetProcessById(spawnedPid);
                            if (p.HasExited)
                            {
                                stillAlive = false;
                                break;
                            }
                        }
                        catch
                        {
                            stillAlive = false;
                            break;
                        }
                        await Task.Delay(25);
                    }
                    await stillAlive.Should().BeFalse();
                    await File.Exists(Path.Combine(runtimeDir, "active-config.json")).Should().BeFalse();
                }
                finally
                {
                    try { if (File.Exists(configPath)) File.Delete(configPath); } catch { }
                }
            }

            serverCts.Cancel();
            try { await serverTask; } catch (OperationCanceledException) { }
        }
        finally
        {
            if (Directory.Exists(rootTemp))
            {
                try { Directory.Delete(rootTemp, recursive: true); } catch { }
            }
        }
    }
}
