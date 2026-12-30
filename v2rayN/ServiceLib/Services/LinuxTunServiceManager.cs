using System.Globalization;
using System.Runtime.InteropServices;
using CliWrap;
using CliWrap.Buffered;

namespace ServiceLib.Services;

/// <summary>
///     Capability-restricted Linux TUN core helper service (<c>v2rayn-tun.service</c>) and Unix socket client.
///     Eliminates plaintext sudo password storage and full-app root execution while enabling unattended TUN startup.
/// </summary>
public static class LinuxTunServiceManager
{
    public const string DaemonCliFlag = "--tun-helper-daemon";
    public const string ServiceName = "v2rayn-tun.service";
    public const string AuthorizedGroupName = "v2rayn";
    public const string DefaultRuntimeDir = "/run/v2rayn-tun";
    public const string DefaultStateDir = "/var/lib/v2rayn-tun";
    public const string DefaultSocketPath = "/run/v2rayn-tun/control.sock";
    public const string SocketPathEnvVar = "V2RAYN_LINUX_TUN_SOCKET";
    public const string PortableInstallRoot = "/usr/local/lib/v2rayn-tun";

    private const int SolSocket = 1;
    private const int SoPeerCred = 17;
    private const int SigTerm = 15;
    private const int AtFdcwd = -100;
    private const uint StatxUidGidMask = 0x00000018U; // STATX_UID | STATX_GID

    private static readonly HashSet<string> _allowedEnvKeys = new(StringComparer.Ordinal)
    {
        Global.V2RayLocalAsset,
        Global.XrayLocalAsset,
        Global.XrayLocalCert,
    };

    public static string GetControlSocketPath()
    {
        var env = Environment.GetEnvironmentVariable(SocketPathEnvVar)?.Trim();
        return !string.IsNullOrEmpty(env) ? env : DefaultSocketPath;
    }

    public static bool HasInstalledServiceUnit()
    {
        if (!OperatingSystem.IsLinux())
        {
            return false;
        }

        return File.Exists($"/etc/systemd/system/{ServiceName}")
               || File.Exists($"/lib/systemd/system/{ServiceName}")
               || File.Exists($"/usr/lib/systemd/system/{ServiceName}");
    }

    public static bool IsPortableServiceInstalled()
    {
        if (!OperatingSystem.IsLinux() || Utils.IsPackagedInstall())
        {
            return false;
        }

        return File.Exists($"/etc/systemd/system/{ServiceName}")
               && Directory.Exists(PortableInstallRoot);
    }

    public static string GetProtectedBaseDirectory()
    {
        if (Utils.IsPackagedInstall())
        {
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(Utils.GetBaseDirectory()));
        }

        return PortableInstallRoot;
    }

    /// <summary>
    ///     Checks whether the restricted Linux TUN service is reachable and authorizes the current UID.
    ///     When a systemd unit file is present on disk, briefly retries during transient daemon restarts (e.g. right after .deb upgrade).
    /// </summary>
    public static bool IsTunServiceReady(string? socketPathOverride = null, int? retryWindowMs = null)
    {
        if (!OperatingSystem.IsLinux() && string.IsNullOrEmpty(socketPathOverride))
        {
            return false;
        }

        var socketPath = socketPathOverride ?? GetControlSocketPath();
        var maxWaitMs = retryWindowMs ?? (HasInstalledServiceUnit() ? 1500 : 0);
        var sw = Stopwatch.StartNew();

        while (true)
        {
            if (TryPingOnce(socketPath, out _))
            {
                return true;
            }

            if (sw.ElapsedMilliseconds >= maxWaitMs)
            {
                return false;
            }

            Thread.Sleep(150);
        }
    }

    public static bool TryPingOnce(string socketPath, out string? errorMessage)
    {
        errorMessage = null;
        if (string.IsNullOrWhiteSpace(socketPath) || !File.Exists(socketPath))
        {
            errorMessage = "TUN helper socket not found";
            return false;
        }

        try
        {
            using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            socket.ReceiveTimeout = 1000;
            socket.SendTimeout = 1000;
            socket.Connect(new UnixDomainSocketEndPoint(socketPath));

            using var stream = new NetworkStream(socket, ownsSocket: false);
            using var writer = new StreamWriter(stream, new UTF8Encoding(false), bufferSize: 1024, leaveOpen: true) { AutoFlush = true };
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 1024, leaveOpen: true);

            writer.WriteLine("""{"action":"ping"}""");
            var line = reader.ReadLine();
            if (string.IsNullOrWhiteSpace(line))
            {
                errorMessage = "empty response from TUN helper";
                return false;
            }

            var evt = JsonUtils.Deserialize<LinuxTunHelperEvent>(line);
            if (evt is { Event: "pong" })
            {
                return true;
            }

            errorMessage = evt?.Message ?? "TUN helper rejected ping";
            return false;
        }
        catch (Exception ex)
        {
            errorMessage = ex.Message;
            return false;
        }
    }

    public static async Task<ICoreProcess?> StartCoreViaServiceAsync(
        CoreInfo coreInfo,
        string configFileName,
        bool displayLog,
        Func<bool, string, Task>? updateFunc,
        string? socketPathOverride = null,
        CancellationToken cancellationToken = default)
    {
        var socketPath = socketPathOverride ?? GetControlSocketPath();
        var binConfigDir = Utils.GetBinConfigPath();
        var fullConfigPath = Path.IsPathRooted(configFileName)
            ? configFileName
            : Utils.GetBinConfigPath(configFileName);

        if (!File.Exists(fullConfigPath))
        {
            throw new FileNotFoundException(ResUI.FailedReadConfiguration, fullConfigPath);
        }

        var configContent = await File.ReadAllTextAsync(fullConfigPath, cancellationToken).ConfigureAwait(false);
        Dictionary<string, string>? filteredEnv = null;
        if (coreInfo.Environment is { Count: > 0 })
        {
            filteredEnv = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var (k, v) in coreInfo.Environment)
            {
                if (_allowedEnvKeys.Contains(k) && !string.IsNullOrWhiteSpace(v))
                {
                    filteredEnv[k] = string.Format(v, coreInfo.AbsolutePath ? fullConfigPath.AppendQuotes() : configFileName);
                }
            }
        }

        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), cancellationToken).ConfigureAwait(false);
            var handle = new LinuxTunRemoteProcess(socket, displayLog, updateFunc);

            var req = new LinuxTunHelperRequest
            {
                Action = "run",
                CoreType = coreInfo.CoreType.ToString(),
                ConfigContent = configContent,
                ClientWorkingDir = binConfigDir,
                Environment = filteredEnv,
            };

            await handle.StartRemoteAsync(req, cancellationToken).ConfigureAwait(false);
            await Task.Delay(100, cancellationToken).ConfigureAwait(false);

            if (handle.HasExited)
            {
                var err = handle.LastErrorMessage ?? ResUI.FailedToRunCore;
                handle.Dispose();
                throw new InvalidOperationException(err);
            }

            return handle;
        }
        catch
        {
            try { socket.Dispose(); } catch { }
            throw;
        }
    }

    public static string GenerateSystemdUnitContent(string daemonExecPath)
    {
        var escapedExec = daemonExecPath.Contains(' ') ? $"\"{daemonExecPath}\"" : daemonExecPath;
        return $"""
            [Unit]
            Description=v2rayN Restricted TUN Core Helper Service
            After=network.target

            [Service]
            Type=simple
            ExecStart={escapedExec} {DaemonCliFlag}
            RuntimeDirectory=v2rayn-tun
            RuntimeDirectoryMode=0755
            StateDirectory=v2rayn-tun
            StateDirectoryMode=0750
            Group={AuthorizedGroupName}
            Restart=on-failure
            RestartSec=2

            CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
            AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
            NoNewPrivileges=yes

            ProtectSystem=strict
            ProtectHome=read-only
            PrivateTmp=yes
            ProtectKernelModules=yes
            ProtectKernelLogs=yes
            ProtectControlGroups=yes
            ProtectClock=yes
            ProtectHostname=yes
            RestrictSUIDSGID=yes
            LockPersonality=yes

            [Install]
            WantedBy=multi-user.target
            """.Replace("\r\n", "\n") + "\n";
    }

    public static async Task<(bool Success, string? ErrorMessage)> InstallOrRepairServiceViaPkexecAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsLinux())
        {
            return (false, "Linux only");
        }

        var currentUser = Environment.UserName;
        var isPackaged = Utils.IsPackagedInstall();
        var sourceBaseDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Utils.GetBaseDirectory()));
        var targetRootDir = isPackaged ? sourceBaseDir : PortableInstallRoot;
        var daemonExecPath = Path.Combine(targetRootDir, "v2rayN");
        var unitContent = GenerateSystemdUnitContent(daemonExecPath);

        var tempUnitFile = Path.Combine(Path.GetTempPath(), $"v2rayn-tun-unit-{Utils.GetGuid(false)}.service");
        try
        {
            await File.WriteAllTextAsync(tempUnitFile, unitContent, new UTF8Encoding(false), cancellationToken).ConfigureAwait(false);
            File.SetUnixFileMode(tempUnitFile, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);

            // Arguments passed positionally to bash ($1..$5) to prevent any shell injection.
            const string script = """
                set -euo pipefail
                is_packaged="$1"
                src_dir="$2"
                dst_dir="$3"
                unit_src="$4"
                target_user="$5"

                if ! getent group v2rayn >/dev/null 2>&1; then
                  groupadd --system v2rayn 2>/dev/null || addgroup --system v2rayn
                fi

                if [[ -n "$target_user" && "$target_user" != "root" ]] && id "$target_user" >/dev/null 2>&1; then
                  usermod -aG v2rayn "$target_user"
                fi

                if [[ "$is_packaged" != "1" ]]; then
                  install -d -m 0755 -o root -g root "$dst_dir"
                  rsync -a --delete --exclude='guiConfigs' --exclude='guiLogs' --exclude='guiTemps' --exclude='guiBackups' --exclude='binConfigs' --exclude='bin/srss' "$src_dir/" "$dst_dir/"
                  chown -R root:root "$dst_dir"
                  find "$dst_dir" -type d -exec chmod 0755 {} +
                  find "$dst_dir" -type f -exec chmod 0644 {} +
                fi

                [[ -f "$dst_dir/v2rayN" ]] && chmod 0755 "$dst_dir/v2rayN"
                [[ -f "$dst_dir/AmazTool" ]] && chmod 0755 "$dst_dir/AmazTool" || true
                for core_bin in "$dst_dir/bin/sing_box/sing-box" "$dst_dir/bin/xray/xray" "$dst_dir/bin/mihomo/mihomo"; do
                  if [[ -f "$core_bin" ]]; then
                    chown root:root "$core_bin"
                    chmod 0755 "$core_bin"
                  fi
                done

                unit_dst="/etc/systemd/system/v2rayn-tun.service"
                if [[ "$is_packaged" == "1" && -f "/lib/systemd/system/v2rayn-tun.service" && ! -f "$unit_dst" ]]; then
                  install -m 0644 -o root -g root "$unit_src" "/lib/systemd/system/v2rayn-tun.service"
                elif [[ "$is_packaged" == "1" && -f "/usr/lib/systemd/system/v2rayn-tun.service" && ! -f "$unit_dst" ]]; then
                  install -m 0644 -o root -g root "$unit_src" "/usr/lib/systemd/system/v2rayn-tun.service"
                else
                  install -m 0644 -o root -g root "$unit_src" "$unit_dst"
                fi

                systemctl daemon-reload
                systemctl enable v2rayn-tun.service
                systemctl restart v2rayn-tun.service
                """;

            var (ok, err) = await RunElevatedBashScriptAsync(
                script.Replace("\r\n", "\n"),
                [isPackaged ? "1" : "0", sourceBaseDir, targetRootDir, tempUnitFile, currentUser],
                cancellationToken).ConfigureAwait(false);

            if (!ok)
            {
                return (false, err);
            }

            return IsTunServiceReady(retryWindowMs: 2500)
                ? (true, null)
                : (false, "v2rayn-tun.service installed, but control socket did not become ready.");
        }
        finally
        {
            try { if (File.Exists(tempUnitFile)) File.Delete(tempUnitFile); } catch { }
        }
    }

    public static async Task<(bool Success, string? ErrorMessage)> UninstallPortableServiceViaPkexecAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsLinux())
        {
            return (false, "Linux only");
        }

        const string script = """
            set -euo pipefail
            systemctl disable --now v2rayn-tun.service >/dev/null 2>&1 || true
            rm -f /etc/systemd/system/v2rayn-tun.service
            rm -rf /usr/local/lib/v2rayn-tun
            systemctl daemon-reload >/dev/null 2>&1 || true
            """;

        return await RunElevatedBashScriptAsync(script.Replace("\r\n", "\n"), [], cancellationToken).ConfigureAwait(false);
    }

    public static async Task<(bool Success, string? ErrorMessage)> InstallUpdatedCoreBinaryViaPkexecAsync(
        ECoreType coreType,
        string stagedExtractedDir,
        CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsLinux())
        {
            return (false, "Linux only");
        }

        var coreSubDir = coreType.ToString().ToLowerInvariant();
        var protectedCoreDir = Path.Combine(GetProtectedBaseDirectory(), "bin", coreSubDir);

        const string script = """
            set -euo pipefail
            src_dir="$1"
            dst_dir="$2"
            install -d -m 0755 -o root -g root "$dst_dir"
            for f in "$src_dir"/*; do
              [[ -f "$f" ]] || continue
              base="$(basename "$f")"
              if [[ "$base" == *.so* ]]; then
                install -m 0644 -o root -g root "$f" "$dst_dir/$base"
              else
                install -m 0755 -o root -g root "$f" "$dst_dir/$base"
              fi
            done
            """;

        return await RunElevatedBashScriptAsync(
            script.Replace("\r\n", "\n"),
            [stagedExtractedDir, protectedCoreDir],
            cancellationToken).ConfigureAwait(false);
    }

    public static async Task<(bool Success, string? ErrorMessage)> RunElevatedBashScriptAsync(
        string scriptContent,
        IReadOnlyList<string> positionalArgs,
        CancellationToken cancellationToken = default)
    {
        if (Environment.IsPrivilegedProcess)
        {
            var directArgs = new List<string>(3 + positionalArgs.Count) { "-c", scriptContent, "_" };
            directArgs.AddRange(positionalArgs);
            var directRes = await Cli.Wrap(Global.LinuxBash)
                .WithArguments(directArgs)
                .WithValidation(CommandResultValidation.None)
                .ExecuteBufferedAsync(cancellationToken)
                .ConfigureAwait(false);
            return directRes.ExitCode == 0
                ? (true, null)
                : (false, FirstNonEmpty(directRes.StandardError, directRes.StandardOutput, $"ExitCode={directRes.ExitCode}"));
        }

        BufferedCommandResult? pkexecRes = null;
        try
        {
            var pkArgs = new List<string>(4 + positionalArgs.Count) { Global.LinuxBash, "-c", scriptContent, "_" };
            pkArgs.AddRange(positionalArgs);
            pkexecRes = await Cli.Wrap("pkexec")
                .WithArguments(pkArgs)
                .WithValidation(CommandResultValidation.None)
                .ExecuteBufferedAsync(cancellationToken)
                .ConfigureAwait(false);
        }
        catch
        {
            pkexecRes = null;
        }

        if (pkexecRes is { ExitCode: 0 })
        {
            return (true, null);
        }

        // 126 / 127 from Polkit agent when user explicitly clicked Cancel -> do not pop up a second terminal window
        if (pkexecRes is { ExitCode: 126 })
        {
            return (false, null);
        }

        // Fallback to interactive terminal sudo only when no graphical Polkit authentication agent is running
        if (pkexecRes is null
            || pkexecRes.StandardError.Contains("authentication agent", StringComparison.OrdinalIgnoreCase)
            || pkexecRes.StandardError.Contains("Error getting authority", StringComparison.OrdinalIgnoreCase))
        {
            var tempScriptFile = Path.Combine(Path.GetTempPath(), $"v2rayn-elev-{Utils.GetGuid(false)}.sh");
            var statusFile = Path.Combine(Path.GetTempPath(), $"v2rayn-elev-rc-{Utils.GetGuid(false)}");
            try
            {
                await File.WriteAllTextAsync(tempScriptFile, "#!/usr/bin/env bash\n" + scriptContent, new UTF8Encoding(false), cancellationToken)
                    .ConfigureAwait(false);
                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(tempScriptFile, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                }

                const string termLauncher =
                    "script_file=\"$1\"; status_file=\"$2\"; shift 2; " +
                    "for term in x-terminal-emulator gnome-terminal konsole xfce4-terminal mate-terminal kitty alacritty xterm; do " +
                    "  if command -v \"$term\" >/dev/null 2>&1; then " +
                    "    \"$term\" -e /bin/bash -c 'sf=\"$1\"; rf=\"$2\"; shift 2; sudo /bin/bash \"$sf\" \"$@\"; echo $? > \"$rf\"' _ \"$script_file\" \"$status_file\" \"$@\" && break; " +
                    "  fi; " +
                    "done";

                var termArgs = new List<string>(5 + positionalArgs.Count) { "-c", termLauncher, "_", tempScriptFile, statusFile };
                termArgs.AddRange(positionalArgs);
                await Cli.Wrap(Global.LinuxBash)
                    .WithArguments(termArgs)
                    .WithValidation(CommandResultValidation.None)
                    .ExecuteBufferedAsync(cancellationToken)
                    .ConfigureAwait(false);

                if (File.Exists(statusFile) && int.TryParse((await File.ReadAllTextAsync(statusFile, cancellationToken).ConfigureAwait(false)).Trim(), out var rc))
                {
                    return rc == 0 ? (true, null) : (false, $"Elevation exited with code {rc}");
                }
            }
            finally
            {
                try { if (File.Exists(tempScriptFile)) File.Delete(tempScriptFile); } catch { }
                try { if (File.Exists(statusFile)) File.Delete(statusFile); } catch { }
            }
        }

        return (false, FirstNonEmpty(pkexecRes?.StandardError, pkexecRes?.StandardOutput, "Privilege elevation failed"));
    }

    private static string FirstNonEmpty(params string?[] candidates)
    {
        foreach (var c in candidates)
        {
            if (!string.IsNullOrWhiteSpace(c))
            {
                return c.Trim();
            }
        }
        return string.Empty;
    }

    #region Daemon Entrypoint & Implementation

    public static async Task<int> RunDaemonMainAsync(string[] args)
    {
        var socketPath = GetControlSocketPath();
        var runtimeDir = Path.GetDirectoryName(socketPath) ?? DefaultRuntimeDir;
        var stateDir = Environment.GetEnvironmentVariable("STATE_DIRECTORY")?.Split(':')[0].NullIfEmpty() ?? DefaultStateDir;
        var baseDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(AppContext.BaseDirectory));

        using var cts = new CancellationTokenSource();
        PosixSignalRegistration? sigTermReg = null;
        PosixSignalRegistration? sigIntReg = null;
        if (!OperatingSystem.IsWindows())
        {
            sigTermReg = PosixSignalRegistration.Create(PosixSignal.SIGTERM, ctx =>
            {
                ctx.Cancel = true;
                cts.Cancel();
            });
            sigIntReg = PosixSignalRegistration.Create(PosixSignal.SIGINT, ctx =>
            {
                ctx.Cancel = true;
                cts.Cancel();
            });
        }

        try
        {
            await using var server = new LinuxTunHelperServer(
                socketPath: socketPath,
                runtimeDir: runtimeDir,
                stateDir: stateDir,
                trustedBaseDir: baseDir,
                enforceRootBinaryOwnership: OperatingSystem.IsLinux() && Environment.IsPrivilegedProcess);

            await server.RunAsync(cts.Token).ConfigureAwait(false);
            return 0;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[v2rayn-tun] fatal error: {ex}");
            return 1;
        }
        finally
        {
            sigTermReg?.Dispose();
            sigIntReg?.Dispose();
        }
    }

    /// <summary>
    ///     Pure parser verifying whether <paramref name="uid" /> is root (0) or belongs to <paramref name="authorizedGroup" />
    ///     via primary GID in <c>/etc/passwd</c> or supplementary member list in <c>/etc/group</c>.
    /// </summary>
    public static bool IsUidInAuthorizedGroup(
        uint uid,
        string passwdContent,
        string groupContent,
        string authorizedGroup = AuthorizedGroupName)
    {
        if (uid == 0)
        {
            return true;
        }

        string? userName = null;
        uint? primaryGid = null;

        foreach (var rawLine in passwdContent.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }
            var parts = line.Split(':');
            if (parts.Length < 4)
            {
                continue;
            }
            if (uint.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var parsedUid)
                && parsedUid == uid)
            {
                userName = parts[0];
                if (uint.TryParse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture, out var parsedGid))
                {
                    primaryGid = parsedGid;
                }
                break;
            }
        }

        if (string.IsNullOrEmpty(userName))
        {
            return false;
        }

        foreach (var rawLine in groupContent.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }
            var parts = line.Split(':');
            if (parts.Length < 4 || !string.Equals(parts[0], authorizedGroup, StringComparison.Ordinal))
            {
                continue;
            }

            if (primaryGid.HasValue
                && uint.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var grpGid)
                && grpGid == primaryGid.Value)
            {
                return true;
            }

            var members = parts[3].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (members.Contains(userName, StringComparer.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public static string SanitizeCoreConfigForSandbox(
        string coreType,
        string rawConfigContent,
        string stateDir,
        string? clientWorkingDir)
    {
        if (!string.Equals(coreType, nameof(ECoreType.sing_box), StringComparison.OrdinalIgnoreCase))
        {
            return rawConfigContent;
        }

        JsonObject? root;
        try
        {
            root = JsonNode.Parse(rawConfigContent) as JsonObject;
        }
        catch
        {
            return rawConfigContent;
        }

        if (root is null)
        {
            return rawConfigContent;
        }

        // 1. Relocate sing-box cache_file into the writable StateDirectory (/var/lib/v2rayn-tun/cache.db)
        //    so ProtectHome=read-only never causes EROFS on ~/.local/share/v2rayN/bin/cache.db.
        if (root["experimental"] is JsonObject expObj
            && expObj["cache_file"] is JsonObject cacheObj)
        {
            cacheObj["path"] = Path.Combine(stateDir, "cache.db");
        }

        // 2. Relocate sing-box file log output (if enabled) into /var/lib/v2rayn-tun/logs/.
        if (root["log"] is JsonObject logObj
            && logObj["output"] is JsonValue outVal
            && outVal.GetValueKind() == JsonValueKind.String
            && outVal.TryGetValue<string>(out var origLogPath)
            && !string.IsNullOrWhiteSpace(origLogPath))
        {
            var logsDir = Path.Combine(stateDir, "logs");
            Directory.CreateDirectory(logsDir);
            var safeFileName = Path.GetFileName(origLogPath);
            if (string.IsNullOrWhiteSpace(safeFileName))
            {
                safeFileName = "sing-box.log";
            }
            logObj["output"] = Path.Combine(logsDir, safeFileName);
        }

        // 3. Resolve any relative local rule-set paths against client's binConfigs working directory.
        if (!string.IsNullOrWhiteSpace(clientWorkingDir)
            && root["route"] is JsonObject routeObj
            && routeObj["rule_set"] is JsonArray rsArr)
        {
            foreach (var item in rsArr.OfType<JsonObject>())
            {
                if (item["type"] is JsonValue tv
                    && tv.GetValueKind() == JsonValueKind.String
                    && tv.TryGetValue<string>(out var rsType)
                    && string.Equals(rsType, "local", StringComparison.OrdinalIgnoreCase)
                    && item["path"] is JsonValue pv
                    && pv.GetValueKind() == JsonValueKind.String
                    && pv.TryGetValue<string>(out var rsPath)
                    && !string.IsNullOrWhiteSpace(rsPath)
                    && !Path.IsPathRooted(rsPath))
                {
                    try
                    {
                        item["path"] = Path.GetFullPath(Path.Combine(clientWorkingDir, rsPath));
                    }
                    catch
                    {
                    }
                }
            }
        }

        return root.ToJsonString();
    }

    internal static bool TryVerifyPeerCredentialsOnLinux(Socket clientSocket, out string? denyReason)
    {
        denyReason = null;
        if (!OperatingSystem.IsLinux())
        {
            return true;
        }

        var fd = (int)clientSocket.SafeHandle.DangerousGetHandle();
        var len = Marshal.SizeOf<UCred>();
        var rc = getsockopt(fd, SolSocket, SoPeerCred, out var cred, ref len);
        if (rc != 0)
        {
            denyReason = $"SO_PEERCRED failed (errno={Marshal.GetLastPInvokeError()})";
            return false;
        }

        try
        {
            var passwd = File.ReadAllText("/etc/passwd");
            var group = File.ReadAllText("/etc/group");
            if (IsUidInAuthorizedGroup(cred.Uid, passwd, group, AuthorizedGroupName))
            {
                return true;
            }

            denyReason = $"UID {cred.Uid} is not a member of system group '{AuthorizedGroupName}'";
            return false;
        }
        catch (Exception ex)
        {
            denyReason = $"failed to verify peer group membership: {ex.Message}";
            return false;
        }
    }

    public static bool TryResolveAndVerifyTrustedCoreBinary(
        string trustedBaseDir,
        string? coreType,
        bool enforceRootOwnership,
        out string exePath,
        out Func<string, string> buildArguments,
        out string? error)
    {
        exePath = string.Empty;
        buildArguments = _ => string.Empty;
        error = null;

        string relSubDir;
        string binName;
        if (string.Equals(coreType, nameof(ECoreType.sing_box), StringComparison.OrdinalIgnoreCase))
        {
            relSubDir = "sing_box";
            binName = Utils.GetExeName("sing-box");
            buildArguments = cfg => $"run -c {cfg.AppendQuotes()} --disable-color";
        }
        else if (string.Equals(coreType, nameof(ECoreType.Xray), StringComparison.OrdinalIgnoreCase))
        {
            relSubDir = "xray";
            binName = Utils.GetExeName("xray");
            buildArguments = cfg => $"run -c {cfg.AppendQuotes()}";
        }
        else if (string.Equals(coreType, nameof(ECoreType.mihomo), StringComparison.OrdinalIgnoreCase))
        {
            relSubDir = "mihomo";
            binName = Utils.GetExeName("mihomo");
            buildArguments = cfg => $"-f {cfg.AppendQuotes()}";
        }
        else
        {
            error = $"unsupported core_type '{coreType}' for restricted TUN helper";
            return false;
        }

        var canonicalBase = Path.TrimEndingDirectorySeparator(Path.GetFullPath(trustedBaseDir));
        var candidate = Path.GetFullPath(Path.Combine(canonicalBase, "bin", relSubDir, binName));

        if (!File.Exists(candidate))
        {
            error = $"trusted core binary not found at '{candidate}'";
            return false;
        }

        var linkTarget = File.ResolveLinkTarget(candidate, returnFinalTarget: true);
        var resolvedExe = linkTarget is not null ? Path.GetFullPath(linkTarget.FullName) : candidate;
        if (!File.Exists(resolvedExe))
        {
            error = $"trusted core symlink target does not exist: '{resolvedExe}'";
            return false;
        }

        if (enforceRootOwnership && OperatingSystem.IsLinux())
        {
            // Verify the binary AND its parent directory chain are root-owned (UID 0) and neither group- nor world-writable.
            string?[] pathsToVerify =
            [
                resolvedExe,
                Path.GetDirectoryName(resolvedExe),
                Path.Combine(canonicalBase, "bin"),
                canonicalBase,
            ];

            foreach (var p in pathsToVerify)
            {
                if (string.IsNullOrEmpty(p))
                {
                    continue;
                }

                var mode = File.GetUnixFileMode(p);
                if ((mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
                {
                    error = $"refusing to execute core binary because '{p}' is group/world-writable ({mode})";
                    return false;
                }

                if (!TryGetLinuxFileOwnerUid(p, out var ownerUid) || ownerUid != 0)
                {
                    error = $"refusing to execute core binary because '{p}' is not owned by root (owner UID={ownerUid})";
                    return false;
                }
            }
        }

        exePath = resolvedExe;
        return true;
    }

    private static bool TryGetLinuxFileOwnerUid(string path, out uint uid)
    {
        uid = uint.MaxValue;
        if (!OperatingSystem.IsLinux())
        {
            return false;
        }

        Span<byte> statxBuf = stackalloc byte[256];
        var rc = statx(AtFdcwd, path, 0, StatxUidGidMask, ref MemoryMarshal.GetReference(statxBuf));
        if (rc != 0)
        {
            return false;
        }

        // Fixed Linux UAPI struct statx layout: stx_uid is __u32 at byte offset 20 on all architectures.
        uid = MemoryMarshal.Read<uint>(statxBuf.Slice(20, 4));
        return true;
    }

    internal static void TrySendSigTerm(Process proc)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        try
        {
            if (!proc.HasExited)
            {
                _ = kill(proc.Id, SigTerm);
            }
        }
        catch
        {
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UCred
    {
        public int Pid;
        public uint Uid;
        public uint Gid;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int getsockopt(int sockfd, int level, int optname, out UCred optval, ref int optlen);

    [DllImport("libc", SetLastError = true)]
    private static extern int kill(int pid, int sig);

    [DllImport("libc", SetLastError = true, ExactSpelling = true)]
    private static extern int statx(
        int dirfd,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string pathname,
        int flags,
        uint mask,
        ref byte statxbuf);

    #endregion Daemon Entrypoint & Implementation
}

public sealed class LinuxTunHelperRequest
{
    [JsonPropertyName("action")]
    public string Action { get; set; } = string.Empty;

    [JsonPropertyName("core_type")]
    public string? CoreType { get; set; }

    [JsonPropertyName("config_content")]
    public string? ConfigContent { get; set; }

    [JsonPropertyName("client_working_dir")]
    public string? ClientWorkingDir { get; set; }

    [JsonPropertyName("environment")]
    public Dictionary<string, string>? Environment { get; set; }
}

public sealed class LinuxTunHelperEvent
{
    [JsonPropertyName("event")]
    public string Event { get; set; } = string.Empty;

    [JsonPropertyName("pid")]
    public int? Pid { get; set; }

    [JsonPropertyName("exit_code")]
    public int? ExitCode { get; set; }

    [JsonPropertyName("message")]
    public string? Message { get; set; }
}

public sealed class LinuxTunHelperServer : IAsyncDisposable
{
    private readonly string _socketPath;
    private readonly string _runtimeDir;
    private readonly string _stateDir;
    private readonly string _trustedBaseDir;
    private readonly bool _enforceRootBinaryOwnership;
    private readonly Func<Socket, (bool Authorized, string? Reason)> _peerAuthorizer;

    private readonly SemaphoreSlim _activeCoreLock = new(1, 1);
    private Process? _activeProcess;
    private Guid _activeSessionId;
    private string? _activeConfigPath;

    public LinuxTunHelperServer(
        string socketPath,
        string runtimeDir,
        string stateDir,
        string trustedBaseDir,
        bool enforceRootBinaryOwnership,
        Func<Socket, (bool Authorized, string? Reason)>? peerAuthorizer = null)
    {
        _socketPath = socketPath;
        _runtimeDir = runtimeDir;
        _stateDir = stateDir;
        _trustedBaseDir = trustedBaseDir;
        _enforceRootBinaryOwnership = enforceRootBinaryOwnership;
        _peerAuthorizer = peerAuthorizer ?? DefaultAuthorizePeer;
    }

    private static (bool Authorized, string? Reason) DefaultAuthorizePeer(Socket sock)
    {
        var ok = LinuxTunServiceManager.TryVerifyPeerCredentialsOnLinux(sock, out var reason);
        return (ok, reason);
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(_runtimeDir);
        Directory.CreateDirectory(_stateDir);

        if (File.Exists(_socketPath))
        {
            try { File.Delete(_socketPath); } catch { }
        }

        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(_socketPath));
        if (!OperatingSystem.IsWindows())
        {
            // Peer authorization is strictly enforced via kernel SO_PEERCRED upon accept so newly added group members
            // work immediately in their active desktop session without requiring an X11/Wayland logout.
            File.SetUnixFileMode(
                _socketPath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite |
                UnixFileMode.GroupRead | UnixFileMode.GroupWrite |
                UnixFileMode.OtherRead | UnixFileMode.OtherWrite);
        }
        listener.Listen(16);

        var clientTasks = new ConcurrentDictionary<Guid, Task>();
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                var client = await listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
                var taskId = Guid.NewGuid();
                var t = HandleClientAsync(client, cancellationToken)
                    .ContinueWith(_ => clientTasks.TryRemove(taskId, out _), TaskScheduler.Default);
                clientTasks[taskId] = t;
            }
        }
        finally
        {
            await StopActiveCoreLockedOrAcquireAsync(expectedSession: null).ConfigureAwait(false);
            try { if (File.Exists(_socketPath)) File.Delete(_socketPath); } catch { }
        }
    }

    private async Task HandleClientAsync(Socket client, CancellationToken daemonToken)
    {
        Guid? ownedSessionId = null;
        var writeLock = new SemaphoreSlim(1, 1);

        try
        {
            await using var stream = new NetworkStream(client, ownsSocket: true);
            await using var writer = new StreamWriter(stream, new UTF8Encoding(false), bufferSize: 4096, leaveOpen: true) { AutoFlush = true };
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);

            async Task SendEventAsync(LinuxTunHelperEvent evt)
            {
                var json = JsonUtils.Serialize(evt, indented: false);
                await writeLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
                try
                {
                    await writer.WriteLineAsync(json).ConfigureAwait(false);
                }
                catch
                {
                }
                finally
                {
                    writeLock.Release();
                }
            }

            var (authorized, denyReason) = _peerAuthorizer(client);
            if (!authorized)
            {
                await SendEventAsync(new LinuxTunHelperEvent
                {
                    Event = "error",
                    Message = $"permission denied: {denyReason}",
                }).ConfigureAwait(false);
                return;
            }

            var firstLine = await reader.ReadLineAsync(daemonToken).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(firstLine))
            {
                return;
            }

            var req = JsonUtils.Deserialize<LinuxTunHelperRequest>(firstLine);
            if (req is null)
            {
                await SendEventAsync(new LinuxTunHelperEvent { Event = "error", Message = "malformed JSON request" }).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Action, "ping", StringComparison.OrdinalIgnoreCase))
            {
                await SendEventAsync(new LinuxTunHelperEvent { Event = "pong" }).ConfigureAwait(false);
                return;
            }

            if (string.Equals(req.Action, "stop", StringComparison.OrdinalIgnoreCase))
            {
                await StopActiveCoreLockedOrAcquireAsync(expectedSession: null).ConfigureAwait(false);
                await SendEventAsync(new LinuxTunHelperEvent { Event = "exited", ExitCode = 0 }).ConfigureAwait(false);
                return;
            }

            if (!string.Equals(req.Action, "run", StringComparison.OrdinalIgnoreCase))
            {
                await SendEventAsync(new LinuxTunHelperEvent { Event = "error", Message = $"unknown action '{req.Action}'" }).ConfigureAwait(false);
                return;
            }

            if (string.IsNullOrWhiteSpace(req.ConfigContent))
            {
                await SendEventAsync(new LinuxTunHelperEvent { Event = "error", Message = "config_content is empty" }).ConfigureAwait(false);
                return;
            }

            if (!LinuxTunServiceManager.TryResolveAndVerifyTrustedCoreBinary(
                    _trustedBaseDir,
                    req.CoreType,
                    _enforceRootBinaryOwnership,
                    out var coreExePath,
                    out var buildArgs,
                    out var binErr))
            {
                await SendEventAsync(new LinuxTunHelperEvent { Event = "error", Message = binErr }).ConfigureAwait(false);
                return;
            }

            var sanitizedConfig = LinuxTunServiceManager.SanitizeCoreConfigForSandbox(
                req.CoreType!,
                req.ConfigContent,
                _stateDir,
                req.ClientWorkingDir);

            Process childProc;
            var sessionId = Guid.NewGuid();
            await _activeCoreLock.WaitAsync(daemonToken).ConfigureAwait(false);
            try
            {
                await StopActiveCoreUnsafeAsync().ConfigureAwait(false);

                var stagedConfigPath = Path.Combine(_runtimeDir, "active-config.json");
                await File.WriteAllTextAsync(stagedConfigPath, sanitizedConfig, new UTF8Encoding(false), daemonToken).ConfigureAwait(false);
                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(stagedConfigPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }

                var psi = new ProcessStartInfo
                {
                    FileName = coreExePath,
                    Arguments = buildArgs(stagedConfigPath),
                    WorkingDirectory = _stateDir,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8,
                };

                if (req.Environment is { Count: > 0 })
                {
                    foreach (var (k, v) in req.Environment)
                    {
                        if (k is Global.V2RayLocalAsset or Global.XrayLocalAsset or Global.XrayLocalCert)
                        {
                            psi.Environment[k] = v;
                        }
                    }
                }

                childProc = new Process { StartInfo = psi, EnableRaisingEvents = true };
                void OnLogData(object _, DataReceivedEventArgs e)
                {
                    if (!string.IsNullOrEmpty(e.Data))
                    {
                        _ = SendEventAsync(new LinuxTunHelperEvent { Event = "log", Message = e.Data });
                    }
                }

                childProc.OutputDataReceived += OnLogData;
                childProc.ErrorDataReceived += OnLogData;

                if (!childProc.Start())
                {
                    childProc.Dispose();
                    await SendEventAsync(new LinuxTunHelperEvent { Event = "error", Message = "failed to spawn core process" }).ConfigureAwait(false);
                    return;
                }

                childProc.BeginOutputReadLine();
                childProc.BeginErrorReadLine();

                _activeProcess = childProc;
                _activeSessionId = sessionId;
                _activeConfigPath = stagedConfigPath;
                ownedSessionId = sessionId;
            }
            finally
            {
                _activeCoreLock.Release();
            }

            await SendEventAsync(new LinuxTunHelperEvent { Event = "started", Pid = childProc.Id }).ConfigureAwait(false);

            using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(daemonToken);
            var waitProcTask = childProc.WaitForExitAsync(sessionCts.Token);
            var readClientTask = MonitorClientCommandsOrDisconnectAsync(reader, sessionId, sessionCts.Token);

            var completed = await Task.WhenAny(waitProcTask, readClientTask).ConfigureAwait(false);
            if (completed == readClientTask)
            {
                // Client requested stop or disconnected (e.g. v2rayN closed or crashed) -> tear down TUN core cleanly!
                await StopActiveCoreLockedOrAcquireAsync(expectedSession: sessionId).ConfigureAwait(false);
            }

            sessionCts.Cancel();
            int exitCode = 0;
            try { exitCode = childProc.HasExited ? childProc.ExitCode : 0; } catch { }
            await SendEventAsync(new LinuxTunHelperEvent { Event = "exited", ExitCode = exitCode }).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        catch
        {
        }
        finally
        {
            if (ownedSessionId.HasValue)
            {
                await StopActiveCoreLockedOrAcquireAsync(expectedSession: ownedSessionId.Value).ConfigureAwait(false);
            }
            writeLock.Dispose();
        }
    }

    private async Task MonitorClientCommandsOrDisconnectAsync(StreamReader reader, Guid sessionId, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                var line = await reader.ReadLineAsync(token).ConfigureAwait(false);
                if (line is null)
                {
                    // Socket EOF -> client closed or crashed
                    return;
                }
                var cmd = JsonUtils.Deserialize<LinuxTunHelperRequest>(line);
                if (cmd is not null && string.Equals(cmd.Action, "stop", StringComparison.OrdinalIgnoreCase))
                {
                    await StopActiveCoreLockedOrAcquireAsync(expectedSession: sessionId).ConfigureAwait(false);
                    return;
                }
            }
        }
        catch
        {
        }
    }

    private async Task StopActiveCoreLockedOrAcquireAsync(Guid? expectedSession)
    {
        await _activeCoreLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            if (expectedSession.HasValue && _activeSessionId != expectedSession.Value)
            {
                return;
            }
            await StopActiveCoreUnsafeAsync().ConfigureAwait(false);
        }
        finally
        {
            _activeCoreLock.Release();
        }
    }

    private async Task StopActiveCoreUnsafeAsync()
    {
        var proc = _activeProcess;
        var cfgPath = _activeConfigPath;
        _activeProcess = null;
        _activeSessionId = Guid.Empty;
        _activeConfigPath = null;

        if (proc is not null)
        {
            try
            {
                if (!proc.HasExited)
                {
                    // Send SIGTERM first so sing-box cleanly removes nftables auto_redirect table, ip rules, and singbox_tun!
                    LinuxTunServiceManager.TrySendSigTerm(proc);
                    using var termCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(2500));
                    try
                    {
                        await proc.WaitForExitAsync(termCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                }

                if (!proc.HasExited)
                {
                    try { proc.Kill(entireProcessTree: true); } catch { }
                }
            }
            catch
            {
            }
            finally
            {
                try { proc.Dispose(); } catch { }
            }
        }

        if (!string.IsNullOrEmpty(cfgPath))
        {
            try { if (File.Exists(cfgPath)) File.Delete(cfgPath); } catch { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopActiveCoreLockedOrAcquireAsync(expectedSession: null).ConfigureAwait(false);
        try { if (File.Exists(_socketPath)) File.Delete(_socketPath); } catch { }
        _activeCoreLock.Dispose();
    }
}

internal sealed class LinuxTunRemoteProcess : ICoreProcess
{
    private readonly Socket _socket;
    private readonly NetworkStream _stream;
    private readonly StreamWriter _writer;
    private readonly StreamReader _reader;
    private readonly bool _displayLog;
    private readonly Func<bool, string, Task>? _updateFunc;
    private readonly TaskCompletionSource<bool> _exitedTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Task? _pumpTask;
    private volatile bool _hasExited;
    private volatile int _pid = -1;
    private int _disposed;

    public int Id => _pid;
    public IntPtr Handle => IntPtr.Zero;
    public bool HasExited => _hasExited;
    public string? LastErrorMessage { get; private set; }

    public LinuxTunRemoteProcess(Socket socket, bool displayLog, Func<bool, string, Task>? updateFunc)
    {
        _socket = socket;
        _stream = new NetworkStream(socket, ownsSocket: true);
        _writer = new StreamWriter(_stream, new UTF8Encoding(false), bufferSize: 4096, leaveOpen: true) { AutoFlush = true };
        _reader = new StreamReader(_stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
        _displayLog = displayLog;
        _updateFunc = updateFunc;
    }

    public async Task StartRemoteAsync(LinuxTunHelperRequest request, CancellationToken cancellationToken)
    {
        var json = JsonUtils.Serialize(request, indented: false);
        await _writer.WriteLineAsync(json.AsMemory(), cancellationToken).ConfigureAwait(false);

        while (true)
        {
            var line = await _reader.ReadLineAsync(cancellationToken).ConfigureAwait(false);
            if (line is null)
            {
                _hasExited = true;
                _exitedTcs.TrySetResult(true);
                LastErrorMessage ??= "TUN helper closed connection unexpectedly";
                return;
            }

            var evt = JsonUtils.Deserialize<LinuxTunHelperEvent>(line);
            if (evt is null)
            {
                continue;
            }

            if (string.Equals(evt.Event, "started", StringComparison.Ordinal))
            {
                _pid = evt.Pid ?? -1;
                _pumpTask = Task.Run(PumpEventsAsync);
                return;
            }

            if (string.Equals(evt.Event, "log", StringComparison.Ordinal))
            {
                if (_displayLog && !string.IsNullOrEmpty(evt.Message))
                {
                    _ = _updateFunc?.Invoke(false, evt.Message + Environment.NewLine);
                }
                continue;
            }

            if (string.Equals(evt.Event, "error", StringComparison.Ordinal))
            {
                LastErrorMessage = evt.Message;
                if (!string.IsNullOrEmpty(evt.Message))
                {
                    _ = _updateFunc?.Invoke(false, evt.Message + Environment.NewLine);
                }
                _hasExited = true;
                _exitedTcs.TrySetResult(true);
                return;
            }

            if (string.Equals(evt.Event, "exited", StringComparison.Ordinal))
            {
                _hasExited = true;
                _exitedTcs.TrySetResult(true);
                return;
            }
        }
    }

    private async Task PumpEventsAsync()
    {
        try
        {
            while (true)
            {
                var line = await _reader.ReadLineAsync().ConfigureAwait(false);
                if (line is null)
                {
                    break;
                }

                var evt = JsonUtils.Deserialize<LinuxTunHelperEvent>(line);
                if (evt is null)
                {
                    continue;
                }

                if (string.Equals(evt.Event, "log", StringComparison.Ordinal))
                {
                    if (_displayLog && !string.IsNullOrEmpty(evt.Message))
                    {
                        _ = _updateFunc?.Invoke(false, evt.Message + Environment.NewLine);
                    }
                }
                else if (string.Equals(evt.Event, "error", StringComparison.Ordinal))
                {
                    LastErrorMessage = evt.Message;
                    if (!string.IsNullOrEmpty(evt.Message))
                    {
                        _ = _updateFunc?.Invoke(false, evt.Message + Environment.NewLine);
                    }
                }
                else if (string.Equals(evt.Event, "exited", StringComparison.Ordinal))
                {
                    break;
                }
            }
        }
        catch
        {
        }
        finally
        {
            _hasExited = true;
            _exitedTcs.TrySetResult(true);
        }
    }

    public async Task StopAsync()
    {
        if (_hasExited)
        {
            return;
        }

        try
        {
            await _writer.WriteLineAsync("""{"action":"stop"}""").ConfigureAwait(false);
            await Task.WhenAny(_exitedTcs.Task, Task.Delay(TimeSpan.FromSeconds(3))).ConfigureAwait(false);
        }
        catch
        {
        }
        finally
        {
            Dispose();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _hasExited = true;
        _exitedTcs.TrySetResult(true);
        try { _writer.Dispose(); } catch { }
        try { _reader.Dispose(); } catch { }
        try { _stream.Dispose(); } catch { }
        try { _socket.Dispose(); } catch { }
    }
}
