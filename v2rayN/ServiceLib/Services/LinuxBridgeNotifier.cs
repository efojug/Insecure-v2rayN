namespace ServiceLib.Services;

public sealed record LinuxTunInstanceRecord(
    string SessionId,
    string InstanceId,
    long Sequence,
    string TunInterfaceName,
    bool DualStack,
    IReadOnlyList<string>? IncludeInterface,
    string SocketPath);

public sealed class LinuxBridgeNotifyPayload
{
    [JsonPropertyName("schema_version")]
    public int SchemaVersion { get; init; } = 1;

    [JsonPropertyName("event")]
    public required string Event { get; init; }

    [JsonPropertyName("app_version")]
    public required string AppVersion { get; init; }

    [JsonPropertyName("session_id")]
    public required string SessionId { get; init; }

    [JsonPropertyName("instance_id")]
    public required string InstanceId { get; init; }

    [JsonPropertyName("sequence")]
    public required long Sequence { get; init; }

    [JsonPropertyName("tun_interface")]
    public required string TunInterface { get; init; }

    [JsonPropertyName("dual_stack")]
    public required bool DualStack { get; init; }

    [JsonPropertyName("include_interface")]
    public IReadOnlyList<string>? IncludeInterface { get; init; }

    [JsonPropertyName("timestamp_unix_ms")]
    public required long TimestampUnixMs { get; init; }
}

/// <summary>
///     Non-blocking Unix Domain Socket notifier for an optional external Linux L2/L3 bridge service.
///     Sends strictly non-sensitive instance lifecycle events ("candidate_revoking" before CoreStop
///     tears down an active TUN instance, and "candidate_started" after a new candidate starts).
/// </summary>
public static class LinuxBridgeNotifier
{
    public const string EventCandidateStarted = "candidate_started";
    public const string EventCandidateRevoking = "candidate_revoking";
    public const string DefaultTunInterfaceName = "singbox_tun";

    /// <summary>
    ///     Process-lifetime session identifier so an external bridge service can distinguish
    ///     in-process monotonic <c>sequence</c> values across v2rayN restarts.
    /// </summary>
    public static string SessionId { get; } = Guid.NewGuid().ToString("N")[..16];

    private static readonly TimeSpan _defaultTimeout = TimeSpan.FromMilliseconds(150);
    private static long _sequenceCounter;

    public static LinuxTunInstanceRecord? CreateRecordIfApplicable(
        CoreConfigContext mainContext,
        CoreConfigContext? preContext)
    {
        if (preContext is not null || mainContext.LinuxTunOptions is not { } opts)
        {
            return null;
        }

        var socketPath = ResolveSocketPath(opts.BridgeNotifySocketPath);
        if (string.IsNullOrEmpty(socketPath))
        {
            return null;
        }

        var seq = Interlocked.Increment(ref _sequenceCounter);
        var instanceId = Guid.NewGuid().ToString("N")[..16];

        return new LinuxTunInstanceRecord(
            SessionId: SessionId,
            InstanceId: instanceId,
            Sequence: seq,
            TunInterfaceName: string.IsNullOrWhiteSpace(opts.TunInterfaceName) ? DefaultTunInterfaceName : opts.TunInterfaceName,
            DualStack: opts.DualStack,
            IncludeInterface: opts.IncludeInterface?.ToArray(),
            SocketPath: socketPath);
    }

    public static string ResolveSocketPath(string? configuredSocketPath)
    {
        if (!string.IsNullOrWhiteSpace(configuredSocketPath))
        {
            return configuredSocketPath.Trim();
        }

        var envPath = Environment.GetEnvironmentVariable(LinuxTunValidator.BridgeNotifySocketEnvVar)?.Trim();
        if (!string.IsNullOrEmpty(envPath)
            && LinuxTunValidator.TryNormalizeBridgeSocketPath(envPath, out var validEnvPath, out _)
            && !string.IsNullOrEmpty(validEnvPath))
        {
            return validEnvPath;
        }

        return LinuxTunValidator.DefaultBridgeNotifySocketPath;
    }

    public static Task<bool> NotifyRevokingAsync(LinuxTunInstanceRecord? record, TimeSpan? timeout = null)
    {
        return record is null
            ? Task.FromResult(false)
            : SendEventAsync(record, EventCandidateRevoking, includeInterfaces: false, timeout ?? _defaultTimeout);
    }

    public static Task<bool> NotifyCandidateStartedAsync(LinuxTunInstanceRecord? record, TimeSpan? timeout = null)
    {
        return record is null
            ? Task.FromResult(false)
            : SendEventAsync(record, EventCandidateStarted, includeInterfaces: true, timeout ?? _defaultTimeout);
    }

    public static async Task<bool> SendEventAsync(
        LinuxTunInstanceRecord record,
        string eventName,
        bool includeInterfaces,
        TimeSpan timeout)
    {
        if (string.IsNullOrWhiteSpace(record.SocketPath) || (!OperatingSystem.IsWindows() && !Path.Exists(record.SocketPath)))
        {
            return false;
        }

        var payload = new LinuxBridgeNotifyPayload
        {
            SchemaVersion = 1,
            Event = eventName,
            AppVersion = Utils.GetVersion(false),
            SessionId = string.IsNullOrWhiteSpace(record.SessionId) ? SessionId : record.SessionId,
            InstanceId = record.InstanceId,
            Sequence = record.Sequence,
            TunInterface = record.TunInterfaceName,
            DualStack = record.DualStack,
            IncludeInterface = includeInterfaces ? record.IncludeInterface : null,
            TimestampUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
        };

        var json = JsonUtils.Serialize(payload, indented: false);
        if (string.IsNullOrEmpty(json))
        {
            return false;
        }

        var utf8 = Encoding.UTF8.GetBytes(json + "\n");
        return await SendUnixSocketBytesAsync(record.SocketPath, utf8, timeout).ConfigureAwait(false);
    }

    public static async Task<bool> SendUnixSocketBytesAsync(string socketPath, ReadOnlyMemory<byte> payload, TimeSpan timeout)
    {
        if (string.IsNullOrWhiteSpace(socketPath) || (!OperatingSystem.IsWindows() && !Path.Exists(socketPath)))
        {
            return false;
        }

        using var cts = new CancellationTokenSource(timeout);
        var endPoint = new UnixDomainSocketEndPoint(socketPath);

        // Prefer atomic SOCK_DGRAM on Unix/Linux; fall back to SOCK_STREAM if peer listens on stream socket (or on Windows AF_UNIX).
        if (!OperatingSystem.IsWindows())
        {
            try
            {
                using var dgram = new Socket(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);
                await dgram.ConnectAsync(endPoint, cts.Token).ConfigureAwait(false);
                var dgramSlice = payload.Length > 0 && payload.Span[^1] == (byte)'\n'
                    ? payload[..^1]
                    : payload;
                await dgram.SendAsync(dgramSlice, SocketFlags.None, cts.Token).ConfigureAwait(false);
                return true;
            }
            catch (SocketException) when (!cts.IsCancellationRequested)
            {
                // Peer socket may be SOCK_STREAM (e.g. EPROTOTYPE); fall through to stream attempt.
            }
            catch
            {
                return false;
            }
        }

        try
        {
            using var stream = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await stream.ConnectAsync(endPoint, cts.Token).ConfigureAwait(false);
            var offset = 0;
            while (offset < payload.Length)
            {
                var sent = await stream.SendAsync(payload[offset..], SocketFlags.None, cts.Token).ConfigureAwait(false);
                if (sent <= 0)
                {
                    break;
                }
                offset += sent;
            }
            try
            {
                stream.Shutdown(SocketShutdown.Send);
            }
            catch
            {
                // Ignore shutdown errors after write completed.
            }
            return offset == payload.Length;
        }
        catch
        {
            return false;
        }
    }
}
