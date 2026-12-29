using CliWrap;
using CliWrap.Buffered;

namespace ServiceLib.ViewModels;

public partial class CheckUpdateViewModel : MyReactiveObject
{
    private const string _geo = "GeoFiles";
    private readonly ECoreType _v2rayN = ECoreType.v2rayN;
    private List<CheckUpdateModel> _lstUpdated = [];
    private static readonly string _tag = "CheckUpdateViewModel";

    public EventChannel<RxVoid> ReloadRequested { get; } = new();

    public BulkObservableCollection<CheckUpdateModel> CheckUpdateModels { get; } = [];
    public ReactiveCommand<RxVoid, RxVoid> CheckUpdateCmd { get; }
    public ReactiveCommand<RxVoid, RxVoid> CheckOnlyCmd { get; }

    [Reactive] public partial bool EnableUpdateViaProxy { get; set; }
    [Reactive] public partial bool EnableCheckSnapshot { get; set; }

    public CheckUpdateViewModel()
    {
        _config = ConfigTextHandler.Config;

        CheckUpdateCmd = ReactiveCommand.CreateFromTask(CheckUpdate);
        CheckUpdateCmd.ThrownExceptions.Subscribe(ex =>
        {
            Logging.SaveLog(_tag, ex);
            _ = UpdateView(_v2rayN, ex.Message);
        });

        CheckOnlyCmd = ReactiveCommand.CreateFromTask(CheckOnly);
        CheckOnlyCmd.ThrownExceptions.Subscribe(ex =>
        {
            Logging.SaveLog(_tag, ex);
            _ = UpdateView(_v2rayN, ex.Message);
        });

        EnableUpdateViaProxy = _config.CheckUpdateItem.UpdateViaProxy;
        EnableCheckSnapshot = _config.CheckUpdateItem.CheckSnapshot;

        this.WhenAnyValue(x => x.EnableUpdateViaProxy)
            .Subscribe(c => _ = OnUpdateViaProxyChanged());

        this.WhenAnyValue(x => x.EnableCheckSnapshot)
            .Subscribe(c => _ = OnCheckSnapshotChanged());

        AppEvents.HasUpdateNotified
         .AsObservable()
         .ObserveOn(RxSchedulers.MainThreadScheduler)
         .Subscribe(bl => RefreshCheckUpdateItems(bl));

        RefreshCheckUpdateItems(true);
    }

    private void RefreshCheckUpdateItems(bool hasUpdate)
    {
        if (!hasUpdate)
        {
            return;
        }

        var models = CoreInfoManager.Instance.GetCheckUpdateCoreTypes()
                        .Select(t => GetCheckUpdateModel(t))
                        .ToList();

        models.Add(GetGeoFileCheckUpdateModel());

        CheckUpdateModels.ReplaceRange(models);
    }

    private CheckUpdateModel GetCheckUpdateModel(ECoreType coreType)
    {
        if (coreType == _v2rayN && !CoreInfoManager.Instance.IsCheckUpdateSupported(_v2rayN))
        {
            return new()
            {
                IsSelected = false,
                IsCheckPreRelease = false,
                ShowCheckPreRelease = false,
                CoreType = coreType,
                IsGeoFile = false,
                Remarks = ResUI.menuCheckUpdate + $" ({ResUI.MsgNotSupport})",
            };
        }

        AppManager.Instance.LastCheckUpdateResults.TryGetValue(coreType, out var lastResult);
        return new()
        {
            IsSelected = _config.CheckUpdateItem.SelectedCoreTypes?.Contains(coreType.ToString()) ?? true,
            IsCheckPreRelease = _config.CheckUpdateItem.CheckPreReleaseCoreTypes?.Contains(coreType.ToString()) ?? false,
            ShowCheckPreRelease = CoreInfoManager.Instance.GetCheckPreRelease(coreType, true),
            CoreType = coreType,
            IsGeoFile = false,
            Remarks = lastResult ?? ResUI.menuCheckUpdate,
        };
    }

    private CheckUpdateModel GetGeoFileCheckUpdateModel()
    {
        return new()
        {
            IsSelected = _config.CheckUpdateItem.SelectedCoreTypes?.Contains(_geo) ?? true,
            IsCheckPreRelease = false,
            ShowCheckPreRelease = false,
            CoreType = null,
            IsGeoFile = true,
            Remarks = ResUI.menuCheckUpdate,
        };
    }

    private async Task OnUpdateViaProxyChanged()
    {
        if (_config.CheckUpdateItem.UpdateViaProxy == EnableUpdateViaProxy)
        {
            return;
        }
        _config.CheckUpdateItem.UpdateViaProxy = EnableUpdateViaProxy;
        await SaveSelectedCoreTypes();
    }

    private async Task OnCheckSnapshotChanged()
    {
        if (_config.CheckUpdateItem.CheckSnapshot == EnableCheckSnapshot)
        {
            return;
        }
        _config.CheckUpdateItem.CheckSnapshot = EnableCheckSnapshot;
        await SaveSelectedCoreTypes();
    }

    private async Task SaveSelectedCoreTypes()
    {
        _config.CheckUpdateItem.SelectedCoreTypes =
            CheckUpdateModels.Where(t => t.IsSelected == true)
                            .Select(t => t.CoreTypeForStorage)
                            .ToList();

        _config.CheckUpdateItem.CheckPreReleaseCoreTypes =
           CheckUpdateModels.Where(t => t.IsCheckPreRelease == true)
                           .Select(t => t.CoreTypeForStorage)
                           .ToList();

        await ConfigTextHandler.SaveConfig();
    }

    private async Task CheckOnly()
    {
        await Task.Run(CheckOnlyTask);
    }

    private async Task CheckUpdate()
    {
        await Task.Run(CheckUpdateTask);
    }

    private async Task CheckOnlyTask()
    {
        await SaveSelectedCoreTypes();

        for (var k = CheckUpdateModels.Count - 1; k >= 0; k--)
        {
            var item = CheckUpdateModels[k];
            if (item.IsSelected != true)
            {
                continue;
            }

            await UpdateView(item.CoreType, "...");

            if (item.IsGeoFile || item.CoreType == null)
            {
                await UpdateView(item.CoreType, ResUI.menuCheckOnly + $" ({ResUI.MsgNotSupport})");
                continue;
            }

            if (item.CoreType == null)
            {
                await UpdateView(item.CoreType, ResUI.MsgNotSupport);
                continue;
            }

            using var downloadService = await DownloadService.CreateDownloadServiceWithCheck(EnableUpdateViaProxy);
            var updateService = new UpdateService(downloadService, _config, async (success, msg) => await Task.CompletedTask);
            var result = await updateService.CheckHasUpdateOnly(
                item.CoreType.Value,
                item.IsCheckPreRelease,
                checkSnapshot: EnableCheckSnapshot && item.CoreType == _v2rayN);
            if (result.Success && result.Version != null)
            {
                var msg = !string.IsNullOrEmpty(result.Msg)
                    ? result.Msg
                    : string.Format(ResUI.MsgCheckUpdateHasNewVersion, item.CoreType, result.Version);
                await UpdateView(item.CoreType, msg);
            }
            else
            {
                await UpdateView(item.CoreType, result.Msg);
            }
        }
    }

    private async Task CheckUpdateTask()
    {
        _lstUpdated.Clear();
        _lstUpdated = CheckUpdateModels
            .Where(x => x.IsSelected == true)
            .Select(x => new CheckUpdateModel()
            {
                CoreType = x.CoreType,
                IsGeoFile = x.IsGeoFile
            })
            .ToList();
        await SaveSelectedCoreTypes();

        for (var k = CheckUpdateModels.Count - 1; k >= 0; k--)
        {
            var item = CheckUpdateModels[k];
            if (item.IsSelected != true)
            {
                continue;
            }

            await UpdateView(item.CoreType, "...");

            if (item.IsGeoFile)
            {
                await CheckUpdateGeo();
            }
            else if (item.CoreType == _v2rayN)
            {
                if (!CoreInfoManager.Instance.IsCheckUpdateSupported(_v2rayN))
                {
                    await UpdateView(_v2rayN, ResUI.MsgNotSupport);
                    continue;
                }
                await CheckUpdateN(item.IsCheckPreRelease);
            }
            else if (item.CoreType.HasValue)
            {
                await CheckUpdateCore(item, item.IsCheckPreRelease);
            }
        }

        await UpdateFinished();
    }

    private void UpdatedPlusPlus(ECoreType? coreType, string fileName)
    {
        var item = _lstUpdated.FirstOrDefault(x => x.CoreType == coreType);
        if (item == null)
        {
            return;
        }
        item.IsFinished = true;
        if (!fileName.IsNullOrEmpty())
        {
            item.FileName = fileName;
        }
    }

    private async Task CheckUpdateGeo()
    {
        async Task _updateUI(bool success, string msg)
        {
            await UpdateView(null, msg);
            if (success)
            {
                UpdatedPlusPlus(null, "");
            }
        }
        using var downloadService = await DownloadService.CreateDownloadServiceWithCheck(EnableUpdateViaProxy);
        await new UpdateService(downloadService, _config, _updateUI).UpdateGeoFileAll()
            .ContinueWith(t => UpdatedPlusPlus(null, ""));
    }

    private async Task CheckUpdateN(bool preRelease)
    {
        async Task _updateUI(bool success, string msg)
        {
            await UpdateView(_v2rayN, msg);
            if (success)
            {
                await UpdateView(_v2rayN, ResUI.OperationSuccess);
                UpdatedPlusPlus(_v2rayN, msg);
            }
        }
        using var downloadService = await DownloadService.CreateDownloadServiceWithCheck(EnableUpdateViaProxy);
        await new UpdateService(downloadService, _config, _updateUI).CheckUpdateGuiN(preRelease, checkSnapshot: EnableCheckSnapshot)
            .ContinueWith(t => UpdatedPlusPlus(_v2rayN, ""));
    }

    private async Task CheckUpdateCore(CheckUpdateModel model, bool preRelease)
    {
        async Task _updateUI(bool success, string msg)
        {
            await UpdateView(model.CoreType, msg);
            if (success)
            {
                await UpdateView(model.CoreType, ResUI.MsgUpdateV2rayCoreSuccessfullyMore);
                UpdatedPlusPlus(model.CoreType, msg);
            }
        }

        if (model.CoreType.HasValue)
        {
            using var downloadService = await DownloadService.CreateDownloadServiceWithCheck(EnableUpdateViaProxy);
            await new UpdateService(downloadService, _config, _updateUI).CheckUpdateCore(model.CoreType.Value, preRelease)
                .ContinueWith(t => UpdatedPlusPlus(model.CoreType, ""));
        }
    }

    private async Task UpdateFinished()
    {
        if (_lstUpdated.Count > 0 && _lstUpdated.Count(x => x.IsFinished == true) == _lstUpdated.Count)
        {
            await UpdateFinishedSub(false);
            await Task.Delay(2000);
            await UpgradeCore();

            if (_lstUpdated.Any(x => x.CoreType == _v2rayN && x.IsFinished == true))
            {
                await Task.Delay(1000);
                if (await UpgradeN())
                {
                    return;
                }
            }
            await Task.Delay(1000);
            await UpdateFinishedSub(true);
        }
    }

    private async Task UpdateFinishedSub(bool blReload)
    {
        RxSchedulers.MainThreadScheduler.Schedule(() =>
        {
            _ = UpdateFinishedResult(blReload);
        });
        await Task.CompletedTask;
    }

    public async Task UpdateFinishedResult(bool blReload)
    {
        if (blReload)
        {
            ReloadRequested.Publish();
        }
        else
        {
            await CoreManager.Instance.CoreStop();
        }
    }

    private async Task<bool> UpgradeN()
    {
        try
        {
            var fileName = _lstUpdated.FirstOrDefault(x => x.CoreType == _v2rayN)?.FileName;
            if (fileName.IsNullOrEmpty())
            {
                return false;
            }

            if (Utils.IsManagedPackageUpgradeSupported())
            {
                return await UpgradeLinuxManagedPackageAsync(Uri.UnescapeDataString(fileName));
            }

            if (!Utils.UpgradeAppExists(out var upgradeFileName))
            {
                await UpdateView(_v2rayN, ResUI.UpgradeAppNotExistTip);
                NoticeManager.Instance.SendMessageAndEnqueue(ResUI.UpgradeAppNotExistTip);
                Logging.SaveLog("UpgradeApp does not exist");
                return false;
            }

            var id = ProcUtils.ProcessStart(upgradeFileName, fileName, Utils.StartupPath());
            if (id > 0)
            {
                await AppManager.Instance.AppExitAsync(true);
                return true;
            }
        }
        catch (Exception ex)
        {
            await UpdateView(_v2rayN, ex.Message);
        }
        return false;
    }

    private async Task<bool> UpgradeLinuxManagedPackageAsync(string downloadedFile)
    {
        if (!File.Exists(downloadedFile))
        {
            await UpdateView(_v2rayN, ResUI.FailedReadConfiguration);
            return false;
        }

        var isDeb = Utils.IsLinuxDebManagedInstall();
        var ext = isDeb ? ".deb" : ".rpm";
        var stagingPkgPath = Path.Combine(Path.GetTempPath(), $"v2rayN-update-{Utils.GetGuid(false)}{ext}");

        try
        {
            File.Copy(downloadedFile, stagingPkgPath, true);
            try { File.Delete(downloadedFile); } catch { }

            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    stagingPkgPath,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            }

            await UpdateView(_v2rayN, ResUI.MsgUnpacking);

            var installCmd = isDeb
                ? "export DEBIAN_FRONTEND=noninteractive; dpkg -i \"$1\" || apt-get install -f -y"
                : "rpm -Uvh --replacepkgs \"$1\"";

            BufferedCommandResult? installResult = null;

            if (Environment.IsPrivilegedProcess)
            {
                installResult = await Cli.Wrap(Global.LinuxBash)
                    .WithArguments(["-c", installCmd, "_", stagingPkgPath])
                    .WithValidation(CommandResultValidation.None)
                    .ExecuteBufferedAsync();
            }
            else
            {
                if (!AppManager.Instance.LinuxSudoPwd.IsNullOrEmpty())
                {
                    try
                    {
                        installResult = await Cli.Wrap("sudo")
                            .WithArguments(["-S", "-p", "", Global.LinuxBash, "-c", installCmd, "_", stagingPkgPath])
                            .WithStandardInputPipe(PipeSource.FromString(AppManager.Instance.LinuxSudoPwd + "\n"))
                            .WithValidation(CommandResultValidation.None)
                            .ExecuteBufferedAsync();
                    }
                    catch
                    {
                        installResult = null;
                    }
                }

                if (installResult is not { ExitCode: 0 })
                {
                    try
                    {
                        installResult = await Cli.Wrap("pkexec")
                            .WithArguments([Global.LinuxBash, "-c", installCmd, "_", stagingPkgPath])
                            .WithValidation(CommandResultValidation.None)
                            .ExecuteBufferedAsync();
                    }
                    catch
                    {
                        installResult = null;
                    }

                    // Fallback to interactive terminal sudo if no Polkit GUI agent is available (126 = user cancelled)
                    if (installResult is null || (installResult.ExitCode is not 0 and not 126
                        && (installResult.StandardError.Contains("authentication agent", StringComparison.OrdinalIgnoreCase)
                            || installResult.StandardError.Contains("Error getting authority", StringComparison.OrdinalIgnoreCase))))
                    {
                        var termScript =
                            "status_file=\"$2\"; " +
                            "for term in x-terminal-emulator gnome-terminal konsole xfce4-terminal mate-terminal kitty alacritty xterm; do " +
                            "  if command -v \"$term\" >/dev/null 2>&1; then " +
                            "    \"$term\" -e /bin/bash -c 'sudo /bin/bash -c \"$1\" _ \"$2\"; echo $? > \"$3\"' _ \"$3\" \"$1\" \"$status_file\" && break; " +
                            "  fi; " +
                            "done";
                        var statusFile = Path.Combine(Path.GetTempPath(), $"v2rayN-upg-rc-{Utils.GetGuid(false)}");
                        try
                        {
                            await Cli.Wrap(Global.LinuxBash)
                                .WithArguments(["-c", termScript, "_", stagingPkgPath, statusFile, installCmd])
                                .WithValidation(CommandResultValidation.None)
                                .ExecuteBufferedAsync();
                            if (File.Exists(statusFile) && int.TryParse((await File.ReadAllTextAsync(statusFile)).Trim(), out var rc))
                            {
                                installResult = new BufferedCommandResult(rc, DateTimeOffset.Now, DateTimeOffset.Now, string.Empty, string.Empty);
                            }
                        }
                        finally
                        {
                            try { if (File.Exists(statusFile)) File.Delete(statusFile); } catch { }
                        }
                    }
                }
            }

            if (installResult is not { ExitCode: 0 })
            {
                var errDetail = string.IsNullOrWhiteSpace(installResult?.StandardError)
                    ? installResult?.StandardOutput
                    : installResult?.StandardError;
                var msg = string.IsNullOrWhiteSpace(errDetail)
                    ? $"ExitCode={installResult?.ExitCode ?? -1}"
                    : errDetail.Trim();
                Logging.SaveLog($"Linux package upgrade failed ({installResult?.ExitCode}): {msg}");
                await UpdateView(_v2rayN, msg);
                return false;
            }

            await UpdateView(_v2rayN, ResUI.MsgUpdateV2rayCoreSuccessfully);

            var launchExe = File.Exists("/usr/bin/v2rayn") ? "/usr/bin/v2rayn" : Utils.GetExePath();
            Process.Start(new ProcessStartInfo
            {
                FileName = Global.LinuxBash,
                ArgumentList =
                {
                    "-c",
                    "nohup /bin/bash -c 'pid=\"$1\"; exe=\"$2\"; for _ in $(seq 1 50); do kill -0 \"$pid\" 2>/dev/null || break; sleep 0.2; done; exec \"$exe\"' _ \"$1\" \"$2\" >/dev/null 2>&1 &",
                    "_",
                    Environment.ProcessId.ToString(),
                    launchExe,
                },
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = Utils.GetHomePath() ?? "/",
            });

            await AppManager.Instance.AppExitAsync(true);
            return true;
        }
        catch (Exception ex)
        {
            Logging.SaveLog("UpgradeLinuxManagedPackageAsync", ex);
            await UpdateView(_v2rayN, ex.Message);
            return false;
        }
        finally
        {
            try
            {
                if (File.Exists(stagingPkgPath))
                {
                    File.Delete(stagingPkgPath);
                }
            }
            catch
            {
            }
        }
    }

    private async Task UpgradeCore()
    {
        foreach (var item in _lstUpdated)
        {
            if (item.FileName.IsNullOrEmpty() || item.IsGeoFile || item.CoreType == _v2rayN)
            {
                continue;
            }

            var fileName = item.FileName;
            if (!File.Exists(fileName))
            {
                continue;
            }

            var coreTypeStr = item.CoreType?.ToString() ?? "";
            var toPath = Utils.GetBinPath("", coreTypeStr);

            if (fileName.Contains(".tar.gz"))
            {
                FileUtils.DecompressTarFile(fileName, toPath);
                var dir = new DirectoryInfo(toPath);
                if (dir.Exists)
                {
                    foreach (var subDir in dir.GetDirectories())
                    {
                        FileUtils.CopyDirectory(subDir.FullName, toPath, false, true);
                        subDir.Delete(true);
                    }
                }
            }
            else if (fileName.Contains(".gz"))
            {
                FileUtils.DecompressFile(fileName, toPath, coreTypeStr);
            }
            else
            {
                FileUtils.ZipExtractToFile(fileName, toPath, "geo");
            }

            if (Utils.IsNonWindows())
            {
                var filesList = new DirectoryInfo(toPath).GetFiles().Select(u => u.FullName).ToList();
                foreach (var file in filesList)
                {
                    await Utils.SetLinuxChmod(Path.Combine(toPath, coreTypeStr.ToLower()));
                }
            }

            if (item.CoreType.HasValue)
            {
                if (CoreInfoManager.Instance.GetCoreInfo(item.CoreType.Value)?.VersionArg.IsNotEmpty() == true)
                {
                    await CoreInfoManager.Instance.RefreshCoreVersion(item.CoreType.Value);
                }
            }

            await UpdateView(item.CoreType, ResUI.MsgUpdateV2rayCoreSuccessfully);

            if (File.Exists(fileName))
            {
                File.Delete(fileName);
            }
        }
    }

    private async Task UpdateView(ECoreType? coreType, string msg)
    {
        var item = new CheckUpdateModel()
        {
            CoreType = coreType,
            IsGeoFile = coreType == null,
            Remarks = msg,
        };

        RxSchedulers.MainThreadScheduler.Schedule(() =>
        {
            _ = UpdateViewResult(item);
        });
        await Task.CompletedTask;
    }

    public async Task UpdateViewResult(CheckUpdateModel model)
    {
        var found = CheckUpdateModels.FirstOrDefault(t => t.CoreType == model.CoreType && t.IsGeoFile == model.IsGeoFile);
        if (found == null)
        {
            return;
        }
        found.Remarks = model.Remarks;
        await Task.CompletedTask;
    }
}
