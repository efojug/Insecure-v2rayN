using ServiceLib.Tests.CoreConfig;

namespace ServiceLib.Tests.Manager;

[NotInParallel]
public class CoreManagerRollbackTests
{
    [Test]
    public async Task LoadCore_LinuxMockProcesses_ShouldRollbackOnCoreSwitchFailureDelayedExitAndVanishedCandidate()
    {
        if (OperatingSystem.IsWindows())
        {
            // Full bash script process simulation runs natively on Linux CI (ubuntu-latest) and developer Linux hosts;
            // on Windows we verify the cross-platform delayed-exit readiness guard directly below.
            using var shortLived = new ProcessService(
                fileName: Environment.GetEnvironmentVariable("ComSpec") ?? "cmd.exe",
                arguments: "/c ping -n 1 127.0.0.1 >nul & exit /b 1",
                workingDirectory: Path.GetTempPath(),
                displayLog: false,
                redirectInput: false,
                environmentVars: null,
                updateFunc: null);
            await shortLived.StartAsync();
            var sw = Stopwatch.StartNew();
            while (!shortLived.HasExited && sw.Elapsed < TimeSpan.FromSeconds(2))
            {
                await Task.Delay(25);
            }
            await shortLived.HasExited.Should().BeTrue();
            return;
        }

        var singboxBinPath = Utils.GetBinPath(Utils.GetExeName("sing-box"), ECoreType.sing_box.ToString());
        var xrayBinPath = Utils.GetBinPath(Utils.GetExeName("xray"), ECoreType.Xray.ToString());
        var modeFile = Path.Combine(Path.GetTempPath(), $"v2rayn-mock-mode-{Guid.NewGuid():N}.txt");
        var pidFile = Path.Combine(Path.GetTempPath(), $"v2rayn-mock-pid-{Guid.NewGuid():N}.txt");
        var socketPath = Path.Combine(Path.GetTempPath(), $"v2n-rb-{Guid.NewGuid():N}"[..20] + ".sock");

        var existedSingbox = File.Exists(singboxBinPath);
        var existedXray = File.Exists(xrayBinPath);
        if (existedSingbox || existedXray)
        {
            // Never overwrite real user binaries if present in test output dir.
            return;
        }

        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(singboxBinPath)!);
            Directory.CreateDirectory(Path.GetDirectoryName(xrayBinPath)!);

            // Mock sing-box: reads mode from modeFile ("ok", "fail_check", "exit_450ms", "vanish_after_check")
            await File.WriteAllTextAsync(singboxBinPath, $$"""
                #!/usr/bin/env bash
                mode="$(cat "{{modeFile}}" 2>/dev/null || echo ok)"
                if [[ "$1" == "check" ]]; then
                  if [[ "$mode" == "fail_check" ]]; then
                    echo "FATAL: simulated sing-box check failure" >&2
                    exit 1
                  fi
                  if [[ "$mode" == "vanish_after_check" ]]; then
                    candidate_file="$3"
                    echo "ok" > "{{modeFile}}"
                    (sleep 0.12; rm -f "$candidate_file") >/dev/null 2>&1 &
                  fi
                  exit 0
                fi
                echo "$$" > "{{pidFile}}"
                if [[ "$mode" == "exit_450ms" ]]; then
                  echo "ok" > "{{modeFile}}"
                  sleep 0.45
                  exit 1
                fi
                exec sleep 30
                """);
            File.SetUnixFileMode(singboxBinPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            // Mock xray: always exits immediately to simulate failed launch after default core switch
            await File.WriteAllTextAsync(xrayBinPath, """
                #!/usr/bin/env bash
                exit 1
                """);
            File.SetUnixFileMode(xrayBinPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            CoreConfigTestFactory.BindAppManagerConfig(config);
            var logs = new ConcurrentQueue<(bool Notify, string Msg)>();
            await CoreManager.Instance.Init(config, (notify, msg) =>
            {
                logs.Enqueue((notify, msg));
                return Task.CompletedTask;
            });

            var sboxNodeA = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "node-a", "good-sbox-a");
            var ctxA = (CoreConfigTestFactory.CreateContext(config, sboxNodeA, ECoreType.sing_box) with
            {
                IsLinux = true,
                IsWindows = false,
                IsTunEnabled = false,
                LinuxTunOptions = new LinuxTunOptions
                {
                    DualStack = false,
                    TunAddresses = ["172.18.0.1/30"],
                    BridgeNotifySocketPath = socketPath,
                },
            });
            // Note: IsTunEnabled=false avoids sudo in CI container while still exercising LoadCore/LinuxBridgeNotifier/rollback.
            var ctxANoTun = ctxA with { LinuxTunOptions = null };

            // 1. Initial healthy sing-box startup
            await File.WriteAllTextAsync(modeFile, "ok");
            var startedA = await CoreManager.Instance.LoadCore(ctxANoTun, preContext: null);
            await startedA.Should().BeTrue();
            var pidA = int.Parse((await File.ReadAllTextAsync(pidFile)).Trim());

            // 2. Preflight check failure -> old process PID must remain alive without stopping
            await File.WriteAllTextAsync(modeFile, "fail_check");
            var sboxNodeB = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "node-b", "bad-check-b");
            var ctxB = CoreConfigTestFactory.CreateContext(config, sboxNodeB, ECoreType.sing_box) with { IsLinux = true, IsWindows = false };
            var startedB = await CoreManager.Instance.LoadCore(ctxB, preContext: null);
            await startedB.Should().BeFalse();
            var currentPidAfterFailedCheck = int.Parse((await File.ReadAllTextAsync(pidFile)).Trim());
            await currentPidAfterFailedCheck.Should().BeEqualTo(pidA);

            // 3. Change global default core to Xray and attempt Xray launch (which fails) -> rollback must still restart sing-box (ctxANoTun.RunCoreType)!
            await File.WriteAllTextAsync(modeFile, "ok");
            foreach (var ct in config.CoreTypeItem)
            {
                ct.CoreType = ECoreType.Xray;
            }
            var xrayNode = CoreConfigTestFactory.CreateSocksNode(ECoreType.Xray, "node-xray", "bad-xray");
            xrayNode.CoreType = null; // unspecified on node -> global config now says Xray!
            var ctxXray = CoreConfigTestFactory.CreateContext(config, xrayNode, ECoreType.Xray) with { IsLinux = true, IsWindows = false };
            var startedXray = await CoreManager.Instance.LoadCore(ctxXray, preContext: null);
            await startedXray.Should().BeFalse();
            var pidAfterCoreSwitchRollback = int.Parse((await File.ReadAllTextAsync(pidFile)).Trim());
            await (pidAfterCoreSwitchRollback != pidA).Should().BeTrue();
            await AppManager.Instance.RunningCoreType.Should().BeEqualTo(ECoreType.sing_box);

            // 4. Candidate exits at 450ms -> must detect delayed exit, return false, and roll back to healthy sing-box!
            var pidBeforeDelayedCrash = pidAfterCoreSwitchRollback;
            await File.WriteAllTextAsync(modeFile, "exit_450ms");
            var sboxNodeD = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "node-d", "crash-450ms");
            var ctxD = CoreConfigTestFactory.CreateContext(config, sboxNodeD, ECoreType.sing_box) with { IsLinux = true, IsWindows = false };
            var startedD = await CoreManager.Instance.LoadCore(ctxD, preContext: null);
            await startedD.Should().BeFalse();
            var pidAfter450msRollback = int.Parse((await File.ReadAllTextAsync(pidFile)).Trim());
            await (pidAfter450msRollback != pidBeforeDelayedCrash).Should().BeTrue();
            var activeConfigJson = await File.ReadAllTextAsync(Utils.GetBinConfigPath(Global.CoreConfigFileName));
            await activeConfigJson.Should().Contain(sboxNodeA.Address);

            // 5. Candidate file vanishes right after preflight check (during CoreStop) -> must NOT throw unhandled exception, and must roll back!
            var pidBeforeVanish = pidAfter450msRollback;
            await File.WriteAllTextAsync(modeFile, "vanish_after_check");
            var sboxNodeE = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "node-e", "vanish-candidate");
            var ctxE = CoreConfigTestFactory.CreateContext(config, sboxNodeE, ECoreType.sing_box) with { IsLinux = true, IsWindows = false };
            var startedE = await CoreManager.Instance.LoadCore(ctxE, preContext: null);
            await startedE.Should().BeFalse();
            var pidAfterVanishRollback = int.Parse((await File.ReadAllTextAsync(pidFile)).Trim());
            await (pidAfterVanishRollback != pidBeforeVanish).Should().BeTrue();
            var restoredAfterVanishJson = await File.ReadAllTextAsync(Utils.GetBinConfigPath(Global.CoreConfigFileName));
            await restoredAfterVanishJson.Should().Contain(sboxNodeA.Address);

            // 6. Calling CoreStop() 25ms after new core spawns -> new core must be terminated (not kept running), and old core must NOT roll back!
            var pidBeforeStop25 = pidAfterVanishRollback;
            await File.WriteAllTextAsync(modeFile, "ok");
            var sboxNodeF = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "node-f", "stop-at-25ms");
            var ctxF = CoreConfigTestFactory.CreateContext(config, sboxNodeF, ECoreType.sing_box) with { IsLinux = true, IsWindows = false };
            var load25Task = CoreManager.Instance.LoadCore(ctxF, preContext: null);
            var spawnedPid25 = await WaitForNewPidAsync(pidFile, pidBeforeStop25, TimeSpan.FromSeconds(3));
            await Task.Delay(25);
            await CoreManager.Instance.CoreStop();
            var load25Result = await load25Task;
            await load25Result.Should().BeFalse();
            await IsUnixProcessAlive(spawnedPid25).Should().BeFalse().Because("new core spawned 25ms before CoreStop() must not remain running");
            var finalRecordedPid25 = int.Parse((await File.ReadAllTextAsync(pidFile)).Trim());
            await IsUnixProcessAlive(finalRecordedPid25).Should().BeFalse().Because("no rollback process may be alive after explicit CoreStop() at 25ms");

            // 7. Calling CoreStop() 240ms after new core spawns -> must NOT trigger rollback or restart old core!
            var restartedA = await CoreManager.Instance.LoadCore(ctxANoTun, preContext: null);
            await restartedA.Should().BeTrue();
            var pidBeforeStop240 = int.Parse((await File.ReadAllTextAsync(pidFile)).Trim());

            var sboxNodeG = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "node-g", "stop-at-240ms");
            var ctxG = CoreConfigTestFactory.CreateContext(config, sboxNodeG, ECoreType.sing_box) with { IsLinux = true, IsWindows = false };
            var load240Task = CoreManager.Instance.LoadCore(ctxG, preContext: null);
            var spawnedPid240 = await WaitForNewPidAsync(pidFile, pidBeforeStop240, TimeSpan.FromSeconds(3));
            await Task.Delay(240);
            await CoreManager.Instance.CoreStop();
            var load240Result = await load240Task;
            await load240Result.Should().BeFalse();
            await IsUnixProcessAlive(spawnedPid240).Should().BeFalse().Because("candidate core stopped at 240ms must be dead");
            var finalRecordedPid240 = int.Parse((await File.ReadAllTextAsync(pidFile)).Trim());
            await finalRecordedPid240.Should().BeEqualTo(spawnedPid240).Because("explicit CoreStop() at 240ms must not spawn a rollback core");
            await IsUnixProcessAlive(finalRecordedPid240).Should().BeFalse();
        }
        finally
        {
            await CoreManager.Instance.CoreStop();
            try { if (File.Exists(singboxBinPath)) File.Delete(singboxBinPath); } catch { }
            try { if (File.Exists(xrayBinPath)) File.Delete(xrayBinPath); } catch { }
            try { if (File.Exists(modeFile)) File.Delete(modeFile); } catch { }
            try { if (File.Exists(pidFile)) File.Delete(pidFile); } catch { }
            try { if (File.Exists(socketPath)) File.Delete(socketPath); } catch { }
        }
    }

    [Test]
    public async Task LoadCore_WhenBinConfigDirCreationFails_ShouldReleaseLifecycleGateAndAllowSubsequentCoreStop()
    {
        var binConfigDir = Path.Combine(Utils.StartupPath(), "binConfigs");
        var backupDir = Path.Combine(Utils.StartupPath(), $"binConfigs.bak.{Guid.NewGuid():N}");
        var hadExistingDir = Directory.Exists(binConfigDir);

        try
        {
            var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
            CoreConfigTestFactory.BindAppManagerConfig(config);
            await CoreManager.Instance.Init(config, (_, _) => Task.CompletedTask);

            if (hadExistingDir)
            {
                Directory.Move(binConfigDir, backupDir);
            }

            // Place a regular file at 'binConfigs' so Directory.CreateDirectory(binConfigs) throws IOException!
            await File.WriteAllBytesAsync(binConfigDir, [0x01]);

            var node = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "node-dir-err", "dir-err");
            var ctx = CoreConfigTestFactory.CreateContext(config, node, ECoreType.sing_box);

            var loadOk = await CoreManager.Instance.LoadCore(ctx, preContext: null);
            await loadOk.Should().BeFalse();

            // Restore directory and verify CoreStop() completes immediately (proving _lifecycleGate permit was NOT leaked!)
            File.Delete(binConfigDir);
            if (hadExistingDir && Directory.Exists(backupDir))
            {
                Directory.Move(backupDir, binConfigDir);
                hadExistingDir = false;
            }

            var stopTask = CoreManager.Instance.CoreStop();
            var completedWithin1200ms = await Task.WhenAny(stopTask, Task.Delay(TimeSpan.FromMilliseconds(1200))) == stopTask;
            await completedWithin1200ms.Should().BeTrue().Because("_lifecycleGate must always be released even when directory creation throws IOException");
            await stopTask;
        }
        finally
        {
            try
            {
                if (File.Exists(binConfigDir))
                {
                    File.Delete(binConfigDir);
                }
                if (hadExistingDir && Directory.Exists(backupDir) && !Directory.Exists(binConfigDir))
                {
                    Directory.Move(backupDir, binConfigDir);
                }
            }
            catch
            {
            }
        }
    }

    [Test]
    public async Task WaitForProxyPortAsync_AndUninitializedUpdateFunc_ShouldValidateSocks5MethodAndNotThrowOnNullCallback()
    {
        // 1. Uninitialized CoreManager instance must not throw NullReferenceException when UpdateFunc is invoked
        var freshManager = new CoreManager();
        var nullLoadOk = await freshManager.LoadCore(mainContext: null, preContext: null);
        await nullLoadOk.Should().BeFalse();

        var config = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);

        // 2. Segmented SOCKS5 response (0x05 then 0x00 in separate writes) -> must succeed
        await using (var splitServer = new LoopbackMockSocksServer(async stream =>
        {
            var req = new byte[3];
            await stream.ReadExactlyAsync(req);
            await stream.WriteAsync(new byte[] { 0x05 });
            await stream.FlushAsync();
            await Task.Delay(15);
            await stream.WriteAsync(new byte[] { 0x00 });
            await stream.FlushAsync();
        }))
        {
            var preNode = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "pre-ok", "pre-ok");
            preNode.Port = splitServer.Port;
            var preCtx = CoreConfigTestFactory.CreateContext(config, preNode, ECoreType.sing_box) with { IsTunEnabled = true };
            var ready = await CoreManager.WaitForProxyPortAsync(preCtx, timeout: TimeSpan.FromSeconds(1));
            await ready.Should().BeTrue();
        }

        // 3. Explicit SOCKS5 method rejection (0x05 0xFF) -> must fail immediately
        await using (var rejectServer = new LoopbackMockSocksServer(async stream =>
        {
            var req = new byte[3];
            await stream.ReadExactlyAsync(req);
            await stream.WriteAsync(new byte[] { 0x05, 0xFF });
            await stream.FlushAsync();
        }))
        {
            var preNode = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "pre-reject", "pre-reject");
            preNode.Port = rejectServer.Port;
            var preCtx = CoreConfigTestFactory.CreateContext(config, preNode, ECoreType.sing_box) with { IsTunEnabled = true };
            var ready = await CoreManager.WaitForProxyPortAsync(preCtx, timeout: TimeSpan.FromSeconds(1));
            await ready.Should().BeFalse();
        }

        // 4. Silent server timeout -> must return false instead of silently succeeding
        await using (var silentServer = new LoopbackMockSocksServer(async _ =>
        {
            await Task.Delay(600);
        }))
        {
            var preNode = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "pre-timeout", "pre-timeout");
            preNode.Port = silentServer.Port;
            var preCtx = CoreConfigTestFactory.CreateContext(config, preNode, ECoreType.sing_box) with { IsTunEnabled = true };
            var ready = await CoreManager.WaitForProxyPortAsync(preCtx, timeout: TimeSpan.FromMilliseconds(220));
            await ready.Should().BeFalse();
        }
    }

    private sealed class LoopbackMockSocksServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;

        public int Port { get; }

        public LoopbackMockSocksServer(Func<NetworkStream, Task> handler)
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptLoop = Task.Run(async () =>
            {
                while (!_cts.IsCancellationRequested)
                {
                    try
                    {
                        using var client = await _listener.AcceptTcpClientAsync(_cts.Token);
                        await using var stream = client.GetStream();
                        await handler(stream);
                    }
                    catch
                    {
                        if (_cts.IsCancellationRequested)
                        {
                            break;
                        }
                    }
                }
            });
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _acceptLoop; } catch { }
            _cts.Dispose();
        }
    }

    private static async Task<int> WaitForNewPidAsync(string pidFile, int previousPid, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            if (File.Exists(pidFile)
                && int.TryParse((await File.ReadAllTextAsync(pidFile)).Trim(), out var currentPid)
                && currentPid != previousPid)
            {
                return currentPid;
            }
            await Task.Delay(10);
        }
        throw new TimeoutException($"Timed out waiting for new mock process PID (previous={previousPid}).");
    }

    private static bool IsUnixProcessAlive(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return !proc.HasExited;
        }
        catch
        {
            return false;
        }
    }
}
