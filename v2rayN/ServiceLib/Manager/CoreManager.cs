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

    private readonly object _lifecycleSync = new();
    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private CancellationTokenSource? _activeLoadCts;
    private long _stopGeneration;

    private ICoreProcess? _processService;
    private ICoreProcess? _processPreService;
    private LinuxTunInstanceRecord? _activeLinuxTunInstance;
    private CoreConfigContext? _activeMainContext;
    private CoreConfigContext? _activePreContext;
    private CoreConfigContext? _lastRollbackMainContext;
    private CoreConfigContext? _lastRollbackPreContext;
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
                if (Utils.IsLinux() && Utils.IsPackagedInstall())
                {
                    SyncLinuxPackagedDataAssetsAndPurgeDuplicateCores(fromPath, toPath);
                }
                else
                {
                    FileUtils.CopyDirectory(fromPath, toPath, true, false);
                }
            }
        }

        if (Utils.IsNonWindows() && !(Utils.IsLinux() && Utils.IsPackagedInstall()))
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

    private static void SyncLinuxPackagedDataAssetsAndPurgeDuplicateCores(string packagedBinDir, string userBinDir)
    {
        try
        {
            if (Directory.Exists(packagedBinDir))
            {
                Directory.CreateDirectory(userBinDir);

                // Copy only non-executable Geo/rule data files to ~/.local/share/v2rayN/bin (never core binaries).
                foreach (var file in new DirectoryInfo(packagedBinDir).GetFiles())
                {
                    var dstFile = Path.Combine(userBinDir, file.Name);
                    if (!File.Exists(dstFile))
                    {
                        file.CopyTo(dstFile, overwrite: false);
                    }
                }

                var packagedSrss = Path.Combine(packagedBinDir, "srss");
                if (Directory.Exists(packagedSrss))
                {
                    FileUtils.CopyDirectory(packagedSrss, Path.Combine(userBinDir, "srss"), recursive: true, overwrite: false);
                }
            }

            // Remove historical duplicate core folders under ~/.local/share/v2rayN/bin when packaged /opt/v2rayN/bin owns them.
            string[] coreSubDirs = ["sing_box", "xray", "mihomo", "v2fly", "v2fly_v5"];
            foreach (var sub in coreSubDirs)
            {
                var packagedCoreSub = Path.Combine(packagedBinDir, sub);
                var staleUserCoreSub = Path.Combine(userBinDir, sub);
                if (Directory.Exists(packagedCoreSub) && Directory.Exists(staleUserCoreSub))
                {
                    try { Directory.Delete(staleUserCoreSub, recursive: true); } catch { }
                }
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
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

        var entryStopGen = Interlocked.Read(ref _stopGeneration);
        await _lifecycleGate.WaitAsync().ConfigureAwait(false);
        CancellationTokenSource? loadCts = null;
        string? stagingMainPath = null;
        string? stagingPrePath = null;
        try
        {
            loadCts = new CancellationTokenSource();
            lock (_lifecycleSync)
            {
                if (Interlocked.Read(ref _stopGeneration) != entryStopGen)
                {
                    return false;
                }
                _activeLoadCts = loadCts;
            }

            var loadToken = loadCts.Token;
            var node = mainContext.Node;
            string binConfigDir;
            string targetMainPath;
            string targetPrePath;
            try
            {
                binConfigDir = Utils.GetBinConfigPath();
                Directory.CreateDirectory(binConfigDir);

                targetMainPath = Utils.GetBinConfigPath(Global.CoreConfigFileName);
                targetPrePath = Utils.GetBinConfigPath(Global.CorePreConfigFileName);
                stagingMainPath = Utils.GetBinConfigPath($".{Global.CoreConfigFileName}.{Utils.GetGuid(false)}.candidate");
                stagingPrePath = preContext is not null
                    ? Utils.GetBinConfigPath($".{Global.CorePreConfigFileName}.{Utils.GetGuid(false)}.candidate")
                    : null;
            }
            catch (Exception ex)
            {
                Logging.SaveLog(_tag, ex);
                await UpdateFunc(true, ex.Message);
                return false;
            }

            // 1. Generate and preflight-check candidate config(s) BEFORE stopping the currently running core!
            var result = await CoreConfigHandler.GenerateClientConfig(mainContext, stagingMainPath);
            if (IsStopRequested(entryStopGen, loadToken))
            {
                return false;
            }
            if (result.Success != true || !File.Exists(stagingMainPath))
            {
                await UpdateFunc(true, result.Msg ?? ResUI.FailedGenDefaultConfiguration);
                return false;
            }

            TryRestrictUnixCandidatePermissions(stagingMainPath);

            var (mainCheckOk, mainCheckErr) = await PreflightCheckCandidateConfigAsync(
                mainContext.RunCoreType,
                stagingMainPath,
                cancellationToken: loadToken);
            if (IsStopRequested(entryStopGen, loadToken))
            {
                return false;
            }
            if (!mainCheckOk)
            {
                await UpdateFunc(true, mainCheckErr ?? ResUI.FailedGenDefaultConfiguration);
                return false;
            }

            if (preContext is not null && stagingPrePath is not null)
            {
                var preResult = await CoreConfigHandler.GenerateClientConfig(preContext, stagingPrePath);
                if (IsStopRequested(entryStopGen, loadToken))
                {
                    return false;
                }
                if (preResult.Success != true || !File.Exists(stagingPrePath))
                {
                    await UpdateFunc(true, preResult.Msg ?? ResUI.FailedGenDefaultConfiguration);
                    return false;
                }

                TryRestrictUnixCandidatePermissions(stagingPrePath);

                var preCoreType = preContext.Node?.CoreType ?? ECoreType.sing_box;
                var (preCheckOk, preCheckErr) = await PreflightCheckCandidateConfigAsync(
                    preCoreType,
                    stagingPrePath,
                    cancellationToken: loadToken);
                if (IsStopRequested(entryStopGen, loadToken))
                {
                    return false;
                }
                if (!preCheckOk)
                {
                    await UpdateFunc(true, preCheckErr ?? ResUI.FailedGenDefaultConfiguration);
                    return false;
                }
            }

            // 2. Re-verify staged candidate file(s) still exist and no explicit stop arrived right before tearing down active instance.
            if (IsStopRequested(entryStopGen, loadToken))
            {
                return false;
            }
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
            await StopActiveCoreInternalAsync(clearRollbackHistory: false);

            try
            {
                await Task.Delay(100, loadToken);
            }
            catch (OperationCanceledException) when (IsStopRequested(entryStopGen, loadToken))
            {
                await CleanupFailedCandidateProcessesAsync();
                return false;
            }

            if (IsStopRequested(entryStopGen, loadToken))
            {
                await CleanupFailedCandidateProcessesAsync();
                return false;
            }

            // 4. Unified switchover + startup + readiness window:
            //    - Explicit CoreStop() cancels immediately without rolling back or restarting old core.
            //    - Genuine startup error / delayed crash triggers rollback to previous working instance.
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
                    await Task.Delay(100, loadToken);
                    await WindowsUtils.RemoveTunDevice();
                }

                if (await CoreStart(mainContext, loadToken)
                    && await WaitForCoreStartupReadinessAsync(_processService, StartupStabilityWindow, loadToken)
                    && await WaitForProxyPortAsync(preContext, _processService, cancellationToken: loadToken)
                    && !IsStopRequested(entryStopGen, loadToken)
                    && _processService is { HasExited: false }
                    && await CoreStartPreService(preContext, configAlreadyStaged: true, cancellationToken: loadToken)
                    && (preContext is null || await WaitForCoreStartupReadinessAsync(_processPreService, TimeSpan.FromMilliseconds(300), loadToken))
                    && _processService is { HasExited: false })
                {
                    switchedAndReady = true;
                }
                else if (!IsStopRequested(entryStopGen, loadToken))
                {
                    switchoverError = ResUI.FailedToRunCore;
                }
            }
            catch (OperationCanceledException) when (IsStopRequested(entryStopGen, loadToken))
            {
                switchedAndReady = false;
            }
            catch (Exception ex)
            {
                Logging.SaveLog(_tag, ex);
                switchoverError = ex.Message;
                switchedAndReady = false;
            }

            // If user explicitly called CoreStop() during startup/readiness, tear down immediately without rolling back!
            if (IsStopRequested(entryStopGen, loadToken))
            {
                await CleanupFailedCandidateProcessesAsync();
                return false;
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
                    targetPrePath,
                    entryStopGen,
                    loadToken);
                return false;
            }

            if (IsStopRequested(entryStopGen, loadToken))
            {
                await CleanupFailedCandidateProcessesAsync();
                return false;
            }

            _lastRollbackMainContext = previousMainContext;
            _lastRollbackPreContext = previousPreContext;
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
            if (stagingMainPath is not null)
            {
                TryDeleteFileQuietly(stagingMainPath);
            }
            if (stagingPrePath is not null)
            {
                TryDeleteFileQuietly(stagingPrePath);
            }

            if (loadCts is not null)
            {
                lock (_lifecycleSync)
                {
                    if (ReferenceEquals(_activeLoadCts, loadCts))
                    {
                        _activeLoadCts = null;
                    }
                }
                loadCts.Dispose();
            }
            _lifecycleGate.Release();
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
        return await RunProcess(coreInfo, fileName, true, false) as ProcessService;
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
        return await RunProcess(coreInfo, fileName, true, false) as ProcessService;
    }

    public async Task CoreStop()
    {
        CancellationTokenSource? ctsToCancel;
        lock (_lifecycleSync)
        {
            Interlocked.Increment(ref _stopGeneration);
            ctsToCancel = _activeLoadCts;
        }

        try
        {
            ctsToCancel?.Cancel();
        }
        catch
        {
            // Ignore if already disposed
        }

        await _lifecycleGate.WaitAsync().ConfigureAwait(false);
        try
        {
            await StopActiveCoreInternalAsync(clearRollbackHistory: true).ConfigureAwait(false);
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    #region Private

    private bool IsStopRequested(long expectedGeneration, CancellationToken token)
    {
        return token.IsCancellationRequested || Interlocked.Read(ref _stopGeneration) != expectedGeneration;
    }

    private async Task StopActiveCoreInternalAsync(bool clearRollbackHistory)
    {
        try
        {
            _activeMainContext = null;
            _activePreContext = null;
            if (clearRollbackHistory)
            {
                _lastRollbackMainContext = null;
                _lastRollbackPreContext = null;
            }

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

    private async Task<bool> CoreStart(CoreConfigContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var node = context.Node;
        var coreType = context.RunCoreType;
        var coreInfo = CoreInfoManager.Instance.GetCoreInfo(coreType);

        var displayLog = node.ConfigType != EConfigType.Custom || node.DisplayLog;
        var proc = await RunProcess(coreInfo, Global.CoreConfigFileName, displayLog, true, context.IsTunEnabled, cancellationToken);
        if (proc is null)
        {
            return false;
        }
        if (cancellationToken.IsCancellationRequested)
        {
            try { await proc.StopAsync(); proc.Dispose(); } catch { }
            cancellationToken.ThrowIfCancellationRequested();
        }
        _processService = proc;
        return true;
    }

    public static async Task<(bool Success, string? ErrorMessage)> PreflightCheckCandidateConfigAsync(
        ECoreType coreType,
        string candidateConfigPath,
        string? singboxExeOverride = null,
        string? workingDirectoryOverride = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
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

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(8));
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
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return (false, null);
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

    private static async Task<bool> WaitForCoreStartupReadinessAsync(
        ICoreProcess? proc,
        TimeSpan stabilityWindow,
        CancellationToken cancellationToken = default)
    {
        if (proc is null || proc.HasExited || cancellationToken.IsCancellationRequested)
        {
            return false;
        }

        if (stabilityWindow <= TimeSpan.Zero)
        {
            return !proc.HasExited && !cancellationToken.IsCancellationRequested;
        }

        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < stabilityWindow)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (proc.HasExited)
            {
                return false;
            }

            var remaining = stabilityWindow - sw.Elapsed;
            var slice = remaining < TimeSpan.FromMilliseconds(40) ? remaining : TimeSpan.FromMilliseconds(40);
            await Task.Delay(slice, cancellationToken).ConfigureAwait(false);
        }

        return !proc.HasExited && !cancellationToken.IsCancellationRequested;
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
        string targetPrePath,
        long expectedStopGen,
        CancellationToken cancellationToken)
    {
        if (previousMainContext is null || previousMainConfigBytes is null || IsStopRequested(expectedStopGen, cancellationToken))
        {
            return;
        }

        try
        {
            await File.WriteAllBytesAsync(targetMainPath, previousMainConfigBytes, cancellationToken);
            if (previousPreContext is not null && previousPreConfigBytes is not null)
            {
                await File.WriteAllBytesAsync(targetPrePath, previousPreConfigBytes, cancellationToken);
            }

            if (await CoreStart(previousMainContext, cancellationToken)
                && await WaitForCoreStartupReadinessAsync(_processService, TimeSpan.FromMilliseconds(250), cancellationToken))
            {
                if (previousPreContext is not null)
                {
                    if (!await WaitForProxyPortAsync(previousPreContext, _processService, cancellationToken: cancellationToken)
                        || IsStopRequested(expectedStopGen, cancellationToken)
                        || !await CoreStartPreService(previousPreContext, configAlreadyStaged: previousPreConfigBytes is not null, cancellationToken)
                        || !await WaitForCoreStartupReadinessAsync(_processPreService, TimeSpan.FromMilliseconds(250), cancellationToken)
                        || _processService is not { HasExited: false })
                    {
                        await CleanupFailedCandidateProcessesAsync();
                        return;
                    }
                }

                if (IsStopRequested(expectedStopGen, cancellationToken))
                {
                    await CleanupFailedCandidateProcessesAsync();
                    return;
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
        catch (OperationCanceledException) when (IsStopRequested(expectedStopGen, cancellationToken))
        {
            await CleanupFailedCandidateProcessesAsync();
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            await CleanupFailedCandidateProcessesAsync();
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

    private async Task<bool> CoreStartPreService(
        CoreConfigContext? preContext,
        bool configAlreadyStaged = false,
        CancellationToken cancellationToken = default)
    {
        if (preContext is null)
        {
            return true;
        }

        cancellationToken.ThrowIfCancellationRequested();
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
        var proc = await RunProcess(coreInfo, Global.CorePreConfigFileName, true, true, preContext.IsTunEnabled, cancellationToken);
        if (proc is null)
        {
            return false;
        }

        if (cancellationToken.IsCancellationRequested)
        {
            try { await proc.StopAsync(); proc.Dispose(); } catch { }
            cancellationToken.ThrowIfCancellationRequested();
        }

        _processPreService = proc;
        return true;
    }

    private Task UpdateFunc(bool notify, string msg)
    {
        return _updateFunc?.Invoke(notify, msg) ?? Task.CompletedTask;
    }

    public static async Task<bool> WaitForProxyPortAsync(
        CoreConfigContext? preContext,
        ICoreProcess? mainProcess = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (preContext is null || !preContext.IsTunEnabled)
        {
            return true;
        }

        using var timeoutCts = timeout.HasValue
            ? new CancellationTokenSource(timeout.Value)
            : new CancellationTokenSource(Global.LocalFetch);
        using var rootCts = CancellationTokenSource.CreateLinkedTokenSource(timeoutCts.Token, cancellationToken);
        var rootToken = rootCts.Token;

        var port = preContext.Node.Port;
        // SOCKS5 client greeting: VER=5, NMETHODS=1, METHOD=0x00 (no auth)
        ReadOnlyMemory<byte> greeting = new byte[] { 0x05, 0x01, 0x00 };
        var buf = new byte[2];

        while (!rootToken.IsCancellationRequested)
        {
            if (mainProcess is { HasExited: true })
            {
                return false;
            }

            using var tcp = new TcpClient();
            using var attemptCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(rootToken, attemptCts.Token);
            var linkedToken = linkedCts.Token;
            try
            {
                await tcp.ConnectAsync(Global.Loopback, port, linkedToken).ConfigureAwait(false);
                var stream = tcp.GetStream();

                await stream.WriteAsync(greeting, linkedToken).ConfigureAwait(false);
                await stream.ReadExactlyAsync(buf.AsMemory(0, 2), linkedToken).ConfigureAwait(false);

                // Server selection: VER=5, METHOD=0x00 — proxy accepted no-auth and is ready
                if (buf[0] == 0x05 && buf[1] == 0x00)
                {
                    return true;
                }

                Logging.SaveLog($"WaitForProxyPort received rejected/invalid SOCKS5 greeting response 0x{buf[0]:X2} 0x{buf[1]:X2} on port {port}.");
                return false;
            }
            catch (OperationCanceledException)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                if (!rootToken.IsCancellationRequested)
                {
                    continue;
                }
                Logging.SaveLog($"WaitForProxyPort Timeout waiting for proxy port {port} to be ready.");
                return false;
            }
            catch (Exception ex) when (ex is SocketException or EndOfStreamException or IOException)
            {
                if (mainProcess is { HasExited: true })
                {
                    return false;
                }
                try
                {
                    await Task.Delay(40, rootToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    Logging.SaveLog($"WaitForProxyPort Timeout waiting for proxy port {port} to be ready.");
                    return false;
                }
            }
            catch
            {
                // Ignore transient error and retry within timeout window
            }
        }

        Logging.SaveLog($"WaitForProxyPort Timeout waiting for proxy port {port} to be ready.");
        return false;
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

    private async Task<ICoreProcess?> RunProcess(
        CoreInfo? coreInfo,
        string configPath,
        bool displayLog,
        bool mayNeedSudo,
        bool isTunLaunch = false,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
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
                if (Utils.IsLinux())
                {
                    if (Environment.IsPrivilegedProcess)
                    {
                        return await RunProcessNormal(fileName, coreInfo, configPath, displayLog, cancellationToken);
                    }

                    var remoteProc = await LinuxTunServiceManager.StartCoreViaServiceAsync(
                        coreInfo!,
                        configPath,
                        displayLog,
                        _updateFunc,
                        cancellationToken: cancellationToken);
                    if (cancellationToken.IsCancellationRequested && remoteProc is not null)
                    {
                        try { await remoteProc.StopAsync(); remoteProc.Dispose(); } catch { }
                        cancellationToken.ThrowIfCancellationRequested();
                    }
                    return remoteProc;
                }

                await CoreAdminManager.Instance.Init(_config, _updateFunc);
                var sudoProc = await CoreAdminManager.Instance.RunProcessAsLinuxSudo(fileName, coreInfo, configPath);
                _linuxSudo = sudoProc is not null;
                if (cancellationToken.IsCancellationRequested && sudoProc is not null)
                {
                    await CoreAdminManager.Instance.KillProcessAsLinuxSudo();
                    _linuxSudo = false;
                    try { await sudoProc.StopAsync(); sudoProc.Dispose(); } catch { }
                    cancellationToken.ThrowIfCancellationRequested();
                }
                return sudoProc;
            }

            return await RunProcessNormal(fileName, coreInfo, configPath, displayLog, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            await UpdateFunc(mayNeedSudo, ex.Message);
            return null;
        }
    }

    private async Task<ProcessService?> RunProcessNormal(
        string fileName,
        CoreInfo? coreInfo,
        string configPath,
        bool displayLog,
        CancellationToken cancellationToken = default)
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

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            await procService.StartAsync();
            await Task.Delay(100, cancellationToken);

            if (procService is null or { HasExited: true })
            {
                throw new Exception(ResUI.FailedToRunCore);
            }
            AddProcessJob(procService.Handle);

            return procService;
        }
        catch
        {
            try { await procService.StopAsync(); } catch { }
            try { procService.Dispose(); } catch { }
            throw;
        }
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
