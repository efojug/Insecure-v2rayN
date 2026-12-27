using CliWrap;
using CliWrap.Buffered;

namespace ServiceLib.Manager;

/// <summary>
/// Core process processing class
/// </summary>
public class CoreManager
{
    private static readonly Lazy<CoreManager> _instance = new(() => new());
    public static CoreManager Instance => _instance.Value;
    private Config _config;

    [SupportedOSPlatform("windows")]
    private WindowsJobService? _processJob;

    private ProcessService? _processService;
    private ProcessService? _processPreService;
    private LinuxTunInstanceRecord? _activeLinuxTunInstance;
    private CoreConfigContext? _activeMainContext;
    private CoreConfigContext? _activePreContext;
    private bool _linuxSudo = false;
    private Func<bool, string, Task>? _updateFunc;
    private const string _tag = "CoreHandler";

    /// <summary>
    ///     Additional post-spawn liveness window (on top of <see cref="RunProcessNormal" />'s initial 100ms check)
    ///     used to detect delayed core startup failures (e.g. port bind, TUN/nftables setup, or sudo errors at ~200-700ms)
    ///     before committing state or notifying the external bridge daemon.
    /// </summary>
    public TimeSpan StartupStabilityWindow { get; set; } = TimeSpan.FromMilliseconds(750);

    public async Task Init(Config config, Func<bool, string, Task> updateFunc)
    {
        _config = config;
        _updateFunc = updateFunc;

        //Copy the bin folder to the storage location (for init)
        if (Environment.GetEnvironmentVariable(Global.LocalAppData) == "1")
        {
            var fromPath = Utils.GetBaseDirectory("bin");
            var toPath = Utils.GetBinPath("");
            if (fromPath != toPath)
            {
                FileUtils.CopyDirectory(fromPath, toPath, true, false);
            }
        }

        if (Utils.IsNonWindows())
        {
            var coreInfo = CoreInfoManager.Instance.GetCoreInfo();
            foreach (var it in coreInfo)
            {
                if (it.CoreType == ECoreType.v2rayN)
                {
                    if (Utils.UpgradeAppExists(out var upgradeFileName))
                    {
                        await Utils.SetLinuxChmod(upgradeFileName);
                    }
                    continue;
                }

                foreach (var name in it.CoreExes)
                {
                    var exe = Utils.GetBinPath(Utils.GetExeName(name), it.CoreType.ToString());
                    if (File.Exists(exe))
                    {
                        await Utils.SetLinuxChmod(exe);
                    }
                }
            }
        }
    }

    /// <param name="mainContext">Resolved main context (with pre-socks ports already merged if applicable).</param>
    /// <param name="preContext">Optional pre-socks context passed to <see cref="CoreStartPreService"/>.</param>
    public async Task<bool> LoadCore(CoreConfigContext? mainContext, CoreConfigContext? preContext)
    {
        if (mainContext == null)
        {
            await UpdateFunc(false, ResUI.CheckServerSettings);
            return false;
        }

        var node = mainContext.Node;
        var binConfigDir = Utils.GetBinConfigPath();
        Directory.CreateDirectory(binConfigDir);

        var targetMainPath = Utils.GetBinConfigPath(Global.CoreConfigFileName);
        var targetPrePath = Utils.GetBinConfigPath(Global.CorePreConfigFileName);
        var stagingMainPath = Utils.GetBinConfigPath($".{Global.CoreConfigFileName}.{Utils.GetGuid(false)}.candidate");
        var stagingPrePath = preContext is not null
            ? Utils.GetBinConfigPath($".{Global.CorePreConfigFileName}.{Utils.GetGuid(false)}.candidate")
            : null;

        try
        {
            // 1. Generate and preflight-check candidate config(s) BEFORE stopping the currently running core!
            var result = await CoreConfigHandler.GenerateClientConfig(mainContext, stagingMainPath);
            if (result.Success != true || !File.Exists(stagingMainPath))
            {
                await UpdateFunc(true, result.Msg ?? ResUI.FailedGenDefaultConfiguration);
                return false;
            }

            TryRestrictUnixCandidatePermissions(stagingMainPath);

            if (mainContext.LinuxTunOptions is { } linuxOpts)
            {
                var candidateJson = await File.ReadAllTextAsync(stagingMainPath);
                if (!LinuxTunValidator.VerifyFinalLinuxTunCandidateJson(candidateJson, linuxOpts, out var verifyErr))
                {
                    await UpdateFunc(true, LinuxAutoRedirectTexts.MsgSingboxConfigCheckFailed(verifyErr!));
                    return false;
                }
            }

            var (mainCheckOk, mainCheckErr) = await PreflightCheckCandidateConfigAsync(mainContext.RunCoreType, stagingMainPath);
            if (!mainCheckOk)
            {
                await UpdateFunc(true, mainCheckErr ?? ResUI.FailedGenDefaultConfiguration);
                return false;
            }

            if (preContext is not null && stagingPrePath is not null)
            {
                var preResult = await CoreConfigHandler.GenerateClientConfig(preContext, stagingPrePath);
                if (preResult.Success != true || !File.Exists(stagingPrePath))
                {
                    await UpdateFunc(true, preResult.Msg ?? ResUI.FailedGenDefaultConfiguration);
                    return false;
                }

                TryRestrictUnixCandidatePermissions(stagingPrePath);

                var preCoreType = preContext.Node?.CoreType ?? ECoreType.sing_box;
                var (preCheckOk, preCheckErr) = await PreflightCheckCandidateConfigAsync(preCoreType, stagingPrePath);
                if (!preCheckOk)
                {
                    await UpdateFunc(true, preCheckErr ?? ResUI.FailedGenDefaultConfiguration);
                    return false;
                }
            }

            // 2. Re-verify staged candidate file(s) still exist right before stopping the active instance.
            if (!File.Exists(stagingMainPath) || (stagingPrePath is not null && !File.Exists(stagingPrePath)))
            {
                await UpdateFunc(true, ResUI.FailedReadConfiguration);
                return false;
            }

            // 3. Capture last known working config/context snapshot before tearing down active instance.
            var hadActiveInstance = _processService is { HasExited: false } || _linuxSudo;
            var previousMainContext = hadActiveInstance ? _activeMainContext : null;
            var previousPreContext = hadActiveInstance ? _activePreContext : null;
            var previousMainConfigBytes = hadActiveInstance && File.Exists(targetMainPath)
                ? await File.ReadAllBytesAsync(targetMainPath)
                : null;
            var previousPreConfigBytes = hadActiveInstance && previousPreContext is not null && File.Exists(targetPrePath)
                ? await File.ReadAllBytesAsync(targetPrePath)
                : null;

            await UpdateFunc(false, $"{node.GetSummary()}");
            await UpdateFunc(false, $"{Utils.GetRuntimeInfo()}");
            await UpdateFunc(false, string.Format(ResUI.StartService, DateTime.Now.ToString("yyyy/MM/dd HH:mm:ss")));
            await CoreStop();
            await Task.Delay(100);

            // 4. Unified switchover + startup + readiness window: any exception or delayed exit triggers rollback.
            var switchedAndReady = false;
            string? switchoverError = null;
            try
            {
                File.Move(stagingMainPath, targetMainPath, overwrite: true);
                if (stagingPrePath is not null)
                {
                    File.Move(stagingPrePath, targetPrePath, overwrite: true);
                }

                if (Utils.IsWindows() && (mainContext.IsTunEnabled || preContext?.IsTunEnabled == true))
                {
                    await Task.Delay(100);
                    await WindowsUtils.RemoveTunDevice();
                }

                if (await CoreStart(mainContext)
                    && await WaitForCoreStartupReadinessAsync(_processService, StartupStabilityWindow))
                {
                    await WaitForProxyPort(preContext);
                    if (_processService is { HasExited: false }
                        && await CoreStartPreService(preContext, configAlreadyStaged: true)
                        && (preContext is null || await WaitForCoreStartupReadinessAsync(_processPreService, TimeSpan.FromMilliseconds(300))))
                    {
                        switchedAndReady = true;
                    }
                    else
                    {
                        switchoverError = ResUI.FailedToRunCore;
                    }
                }
                else
                {
                    switchoverError = ResUI.FailedToRunCore;
                }
            }
            catch (Exception ex)
            {
                Logging.SaveLog(_tag, ex);
                switchoverError = ex.Message;
                switchedAndReady = false;
            }

            if (!switchedAndReady)
            {
                await CleanupFailedCandidateProcessesAsync();
                if (!string.IsNullOrEmpty(switchoverError))
                {
                    await UpdateFunc(true, switchoverError);
                }
                await TryRollbackPreviousCoreAsync(
                    previousMainContext,
                    previousPreContext,
                    previousMainConfigBytes,
                    previousPreConfigBytes,
                    targetMainPath,
                    targetPrePath);
                return false;
            }

            _activeMainContext = mainContext;
            _activePreContext = preContext;
            AppManager.Instance.RunningCoreType = preContext?.RunCoreType ?? mainContext.RunCoreType;

            var candidateTunInstance = LinuxBridgeNotifier.CreateRecordIfApplicable(mainContext, preContext);
            Interlocked.Exchange(ref _activeLinuxTunInstance, candidateTunInstance);
            if (candidateTunInstance is not null)
            {
                await LinuxBridgeNotifier.NotifyCandidateStartedAsync(candidateTunInstance);
            }

            if (_processService is { HasExited: false })
            {
                await UpdateFunc(true, $"{node.GetSummary()}");
            }

            return true;
        }
        finally
        {
            TryDeleteFileQuietly(stagingMainPath);
            if (stagingPrePath is not null)
            {
                TryDeleteFileQuietly(stagingPrePath);
            }
        }
    }

    public async Task<ProcessService?> LoadCoreConfigSpeedtest(List<ServerTestItem> selecteds)
    {
        var coreType = selecteds.FirstOrDefault()?.CoreType == ECoreType.sing_box ? ECoreType.sing_box : ECoreType.Xray;
        var fileName = string.Format(Global.CoreSpeedtestConfigFileName, Utils.GetGuid(false));
        var configPath = Utils.GetBinConfigPath(fileName);
        var result = await CoreConfigHandler.GenerateClientSpeedtestConfig(_config, configPath, selecteds, coreType);
        await UpdateFunc(false, result.Msg);
        if (result.Success != true)
        {
            return null;
        }

        await UpdateFunc(false, string.Format(ResUI.StartService, DateTime.Now.ToString("yyyy/MM/dd HH:mm:ss")));
        await UpdateFunc(false, configPath);

        var coreInfo = CoreInfoManager.Instance.GetCoreInfo(coreType);
        return await RunProcess(coreInfo, fileName, true, false);
    }

    public async Task<ProcessService?> LoadCoreConfigSpeedtest(ServerTestItem testItem)
    {
        var node = await ConfigDbQuery.GetProfileItem(testItem.IndexId);
        if (node is null)
        {
            return null;
        }

        var fileName = string.Format(Global.CoreSpeedtestConfigFileName, Utils.GetGuid(false));
        var configPath = Utils.GetBinConfigPath(fileName);
        var (context, _) = await CoreConfigContextBuilder.Build(_config, node);
        var result = await CoreConfigHandler.GenerateClientSpeedtestConfig(_config, context, testItem, configPath);
        if (result.Success != true)
        {
            return null;
        }

        var coreType = context.RunCoreType;
        var coreInfo = CoreInfoManager.Instance.GetCoreInfo(coreType);
        return await RunProcess(coreInfo, fileName, true, false);
    }

    public async Task CoreStop()
    {
        try
        {
            _activeMainContext = null;
            _activePreContext = null;
            var previousTunInstance = Interlocked.Exchange(ref _activeLinuxTunInstance, null);
            if (previousTunInstance is not null)
            {
                await LinuxBridgeNotifier.NotifyRevokingAsync(previousTunInstance);
            }

            if (_linuxSudo)
            {
                await CoreAdminManager.Instance.KillProcessAsLinuxSudo();
                _linuxSudo = false;
            }

            if (_processService != null)
            {
                await _processService.StopAsync();
                _processService.Dispose();
                _processService = null;
            }

            if (_processPreService != null)
            {
                await _processPreService.StopAsync();
                _processPreService.Dispose();
                _processPreService = null;
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    #region Private

    private async Task<bool> CoreStart(CoreConfigContext context)
    {
        var node = context.Node;
        var coreType = context.RunCoreType;
        var coreInfo = CoreInfoManager.Instance.GetCoreInfo(coreType);

        var displayLog = node.ConfigType != EConfigType.Custom || node.DisplayLog;
        var proc = await RunProcess(coreInfo, Global.CoreConfigFileName, displayLog, true, context.IsTunEnabled);
        if (proc is null)
        {
            return false;
        }
        _processService = proc;
        return true;
    }

    public static async Task<(bool Success, string? ErrorMessage)> PreflightCheckCandidateConfigAsync(
        ECoreType coreType,
        string candidateConfigPath,
        string? singboxExeOverride = null,
        string? workingDirectoryOverride = null,
        TimeSpan? timeout = null)
    {
        if (coreType != ECoreType.sing_box)
        {
            return (true, null);
        }

        if (string.IsNullOrWhiteSpace(candidateConfigPath) || !File.Exists(candidateConfigPath))
        {
            return (false, ResUI.FailedReadConfiguration);
        }

        string? exePath = singboxExeOverride;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            var coreInfo = CoreInfoManager.Instance.GetCoreInfo(ECoreType.sing_box);
            exePath = CoreInfoManager.Instance.GetCoreExecFile(coreInfo, out var missingMsg);
            if (exePath.IsNullOrEmpty() || !File.Exists(exePath))
            {
                return (false, missingMsg);
            }
        }
        else if (!File.Exists(exePath))
        {
            return (false, $"sing-box executable not found: {exePath}");
        }

        var workDir = workingDirectoryOverride ?? Utils.GetBinConfigPath();
        Directory.CreateDirectory(workDir);

        using var cts = new CancellationTokenSource(timeout ?? TimeSpan.FromSeconds(8));
        try
        {
            var checkResult = await Cli.Wrap(exePath)
                .WithArguments(["check", "-c", candidateConfigPath])
                .WithWorkingDirectory(workDir)
                .WithValidation(CommandResultValidation.None)
                .ExecuteBufferedAsync(cts.Token)
                .ConfigureAwait(false);

            if (checkResult.ExitCode == 0)
            {
                return (true, null);
            }

            var rawErr = string.IsNullOrWhiteSpace(checkResult.StandardError)
                ? checkResult.StandardOutput
                : checkResult.StandardError;
            var detail = string.IsNullOrWhiteSpace(rawErr)
                ? $"exit code {checkResult.ExitCode}"
                : rawErr.Trim();
            return (false, LinuxAutoRedirectTexts.MsgSingboxConfigCheckFailed(detail));
        }
        catch (OperationCanceledException)
        {
            return (false, LinuxAutoRedirectTexts.MsgSingboxConfigCheckFailed("sing-box check timed out"));
        }
        catch (Exception ex)
        {
            return (false, LinuxAutoRedirectTexts.MsgSingboxConfigCheckFailed(ex.Message));
        }
    }

    private static async Task<bool> WaitForCoreStartupReadinessAsync(ProcessService? proc, TimeSpan stabilityWindow)
    {
        if (proc is null || proc.HasExited)
        {
            return false;
        }

        if (stabilityWindow <= TimeSpan.Zero)
        {
            return !proc.HasExited;
        }

        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < stabilityWindow)
        {
            if (proc.HasExited)
            {
                return false;
            }

            var remaining = stabilityWindow - sw.Elapsed;
            var slice = remaining < TimeSpan.FromMilliseconds(40) ? remaining : TimeSpan.FromMilliseconds(40);
            await Task.Delay(slice).ConfigureAwait(false);
        }

        return !proc.HasExited;
    }

    private async Task CleanupFailedCandidateProcessesAsync()
    {
        try
        {
            if (_linuxSudo)
            {
                await CoreAdminManager.Instance.KillProcessAsLinuxSudo();
                _linuxSudo = false;
            }

            if (_processService != null)
            {
                await _processService.StopAsync();
                _processService.Dispose();
                _processService = null;
            }

            if (_processPreService != null)
            {
                await _processPreService.StopAsync();
                _processPreService.Dispose();
                _processPreService = null;
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private async Task TryRollbackPreviousCoreAsync(
        CoreConfigContext? previousMainContext,
        CoreConfigContext? previousPreContext,
        byte[]? previousMainConfigBytes,
        byte[]? previousPreConfigBytes,
        string targetMainPath,
        string targetPrePath)
    {
        if (previousMainContext is null || previousMainConfigBytes is null)
        {
            return;
        }

        try
        {
            await File.WriteAllBytesAsync(targetMainPath, previousMainConfigBytes);
            if (previousPreContext is not null && previousPreConfigBytes is not null)
            {
                await File.WriteAllBytesAsync(targetPrePath, previousPreConfigBytes);
            }

            if (await CoreStart(previousMainContext)
                && await WaitForCoreStartupReadinessAsync(_processService, TimeSpan.FromMilliseconds(250)))
            {
                if (previousPreContext is not null)
                {
                    await WaitForProxyPort(previousPreContext);
                    if (!await CoreStartPreService(previousPreContext, configAlreadyStaged: previousPreConfigBytes is not null))
                    {
                        await CleanupFailedCandidateProcessesAsync();
                        return;
                    }
                }

                _activeMainContext = previousMainContext;
                _activePreContext = previousPreContext;
                AppManager.Instance.RunningCoreType = previousPreContext?.RunCoreType ?? previousMainContext.RunCoreType;
                var restoredTunRecord = LinuxBridgeNotifier.CreateRecordIfApplicable(previousMainContext, previousPreContext);
                Interlocked.Exchange(ref _activeLinuxTunInstance, restoredTunRecord);
                if (restoredTunRecord is not null)
                {
                    await LinuxBridgeNotifier.NotifyCandidateStartedAsync(restoredTunRecord);
                }
            }
            else
            {
                await CleanupFailedCandidateProcessesAsync();
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private static void TryRestrictUnixCandidatePermissions(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        catch
        {
            // Ignore on filesystems that do not support chmod
        }
    }

    private static void TryDeleteFileQuietly(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Ignore temp cleanup failure
        }
    }

    private async Task<bool> CoreStartPreService(CoreConfigContext? preContext, bool configAlreadyStaged = false)
    {
        if (preContext is null)
        {
            return true;
        }

        if (_processService is not { HasExited: false })
        {
            await UpdateFunc(true, ResUI.FailedToRunCore);
            return false;
        }

        var preCoreType = preContext.Node?.CoreType ?? ECoreType.sing_box;
        if (!configAlreadyStaged)
        {
            var fileName = Utils.GetBinConfigPath(Global.CorePreConfigFileName);
            var result = await CoreConfigHandler.GenerateClientConfig(preContext, fileName);
            if (!result.Success)
            {
                // Previously this result was ignored, so a missing/invalid
                // configPre.json made Linux TUN fail without any actionable error.
                await UpdateFunc(true, result.Msg ?? ResUI.FailedGenDefaultConfiguration);
                return false;
            }
        }

        var coreInfo = CoreInfoManager.Instance.GetCoreInfo(preCoreType);
        var proc = await RunProcess(coreInfo, Global.CorePreConfigFileName, true, true, preContext.IsTunEnabled);
        if (proc is null)
        {
            return false;
        }

        _processPreService = proc;
        return true;
    }

    private async Task UpdateFunc(bool notify, string msg)
    {
        await _updateFunc?.Invoke(notify, msg);
    }

    private static async Task WaitForProxyPort(CoreConfigContext? preContext)
    {
        if (preContext is null)
        {
            return;
        }
        if (!preContext.IsTunEnabled)
        {
            return;
        }

        using var rootCts = new CancellationTokenSource(Global.LocalFetch);
        var rootToken = rootCts.Token;

        var port = preContext.Node.Port;
        // SOCKS5 client greeting: VER=5, NMETHODS=1, METHOD=0x00 (no auth)
        ReadOnlyMemory<byte> greeting = new byte[] { 0x05, 0x01, 0x00 };
        var buf = new byte[2];

        while (!rootToken.IsCancellationRequested)
        {
            using var tcp = new TcpClient();
            using var attemptCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(rootToken, attemptCts.Token);
            var linkedToken = linkedCts.Token;
            try
            {
                await tcp.ConnectAsync(Global.Loopback, port, linkedToken);
                var stream = tcp.GetStream();

                await stream.WriteAsync(greeting, linkedToken);

                var read = await stream.ReadAsync(buf.AsMemory(0, 2), linkedToken);

                // Server selection: VER=5, METHOD=0x00 — proxy is fully ready
                if (read == 2 && buf[0] == 0x05)
                {
                    return;
                }
            }
            catch (OperationCanceledException)
            {
                if (!rootToken.IsCancellationRequested)
                {
                    continue;
                }
                Logging.SaveLog($"WaitForProxyPort Timeout waiting for proxy port {port} to be ready.");
                return;
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
            {
                // Connection refused, proxy not ready yet, wait 50ms before retrying
                try
                {
                    await Task.Delay(50, rootToken);
                }
                catch (OperationCanceledException)
                {
                    Logging.SaveLog($"WaitForProxyPort Timeout waiting for proxy port {port} to be ready.");
                    return;
                }
            }
            catch
            {
                // Ignore other exceptions and continue
            }
        }
    }

    #endregion Private

    #region Process

    /// <summary>
    ///     Decides whether a core launch must be elevated on non-Windows platforms.
    ///     The TUN state comes from the immutable <see cref="CoreConfigContext" /> snapshot that
    ///     generated the config, never from the live mutable config: the generated config and the
    ///     launch mode must always agree, even if TUN is toggled while a reload is in flight.
    /// </summary>
    public static bool ShouldRunAsSudo(bool isTunLaunch, ECoreType? coreType, bool isNonWindows)
    {
        return isTunLaunch
            && coreType is ECoreType.sing_box or ECoreType.mihomo or ECoreType.Xray
            && isNonWindows;
    }

    private async Task<ProcessService?> RunProcess(CoreInfo? coreInfo, string configPath, bool displayLog, bool mayNeedSudo, bool isTunLaunch = false)
    {
        var fileName = CoreInfoManager.Instance.GetCoreExecFile(coreInfo, out var msg);
        if (fileName.IsNullOrEmpty())
        {
            await UpdateFunc(mayNeedSudo, msg);
            return null;
        }

        try
        {
            if (mayNeedSudo
                && ShouldRunAsSudo(isTunLaunch, coreInfo.CoreType, Utils.IsNonWindows()))
            {
                await CoreAdminManager.Instance.Init(_config, _updateFunc);
                var sudoProc = await CoreAdminManager.Instance.RunProcessAsLinuxSudo(fileName, coreInfo, configPath);
                _linuxSudo = sudoProc is not null;
                return sudoProc;
            }

            return await RunProcessNormal(fileName, coreInfo, configPath, displayLog);
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            await UpdateFunc(mayNeedSudo, ex.Message);
            return null;
        }
    }

    private async Task<ProcessService?> RunProcessNormal(string fileName, CoreInfo? coreInfo, string configPath, bool displayLog)
    {
        var environmentVars = new Dictionary<string, string>();
        foreach (var kv in coreInfo.Environment)
        {
            environmentVars[kv.Key] = string.Format(kv.Value, coreInfo.AbsolutePath ? Utils.GetBinConfigPath(configPath).AppendQuotes() : configPath);
        }

        var procService = new ProcessService(
            fileName: fileName,
            arguments: string.Format(coreInfo.Arguments, coreInfo.AbsolutePath ? Utils.GetBinConfigPath(configPath).AppendQuotes() : configPath),
            workingDirectory: Utils.GetBinConfigPath(),
            displayLog: displayLog,
            redirectInput: false,
            environmentVars: environmentVars,
            updateFunc: _updateFunc
        );

        await procService.StartAsync();

        await Task.Delay(100);

        if (procService is null or { HasExited: true })
        {
            throw new Exception(ResUI.FailedToRunCore);
        }
        AddProcessJob(procService.Handle);

        return procService;
    }

    private void AddProcessJob(nint processHandle)
    {
        if (Utils.IsWindows())
        {
            _processJob ??= new();
            try
            {
                _processJob?.AddProcess(processHandle);
            }
            catch { }
        }
    }

    #endregion Process
}
