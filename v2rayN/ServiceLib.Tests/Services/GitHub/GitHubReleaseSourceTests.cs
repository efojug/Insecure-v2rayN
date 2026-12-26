using ServiceLib.Services.GitHub;

namespace ServiceLib.Tests.Services.GitHub;

public class GitHubReleaseSourceTests
{
    [Test]
    public async Task GetLatestTag_ReportsLatestRedirectStage()
    {
        await using var server = new RouteServer();
        server.Map("/latest", 302, location: "/tag/v1.0.0");
        server.Map("/tag/v1.0.0", 200);

        var stages = new List<EGitHubReleaseStage>();
        var tag = await GetLatestTag(server, stages, preRelease: false, lockedMaxVersion: null);

        await tag.Should().BeEqualTo("v1.0.0");
        await stages.Count.Should().BeEqualTo(1);
        await stages[0].Should().BeEqualTo(EGitHubReleaseStage.LatestRedirect);
    }

    [Test]
    public async Task GetLatestTag_ReportsReleasesApiStageWhenVersionIsLocked()
    {
        await using var server = new RouteServer();
        server.Map("/releases", 200, """
            [
              { "tag_name": "v1.2.0", "prerelease": false },
              { "tag_name": "v1.1.0", "prerelease": false }
            ]
            """);

        var stages = new List<EGitHubReleaseStage>();
        var tag = await GetLatestTag(server, stages, preRelease: false, lockedMaxVersion: new SemanticVersion(1, 2, 0));

        await tag.Should().BeEqualTo("v1.2.0");
        await string.Join(",", stages).Should().BeEqualTo("GitRefs,GitRefsFailed,ReleasesApi");
    }

    [Test]
    public async Task GetLatestTag_UsesGitRefsBeforeReleasesApi()
    {
        await using var server = new RouteServer();
        server.Map("/releases", 500);
        server.Map("/info/refs", 200,
            "001e# service=git-upload-pack\n"
            + "0000"
            + "0044aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/tags/v2.0.0\n");
        server.Map("/tag/v2.0.0", 200);

        var stages = new List<EGitHubReleaseStage>();
        var tag = await GetLatestTag(server, stages, preRelease: true, lockedMaxVersion: null);

        await tag.Should().BeEqualTo("v2.0.0");
        await string.Join(",", stages).Should().BeEqualTo("GitRefs");
    }

    [Test]
    public async Task GetLatestTag_FallsBackToReleasesApiWhenGitRefsFail()
    {
        await using var server = new RouteServer();
        server.Map("/info/refs", 500);
        server.Map("/releases", 200, """
            [
              { "tag_name": "v2.0.0-beta.1", "prerelease": true }
            ]
            """);

        var stages = new List<EGitHubReleaseStage>();
        var tag = await GetLatestTag(server, stages, preRelease: true, lockedMaxVersion: null);

        await tag.Should().BeEqualTo("v2.0.0-beta.1");
        await string.Join(",", stages).Should().BeEqualTo("GitRefs,GitRefsFailed,ReleasesApi");
    }

    [Test]
    public async Task GetLatestTag_ReportsFailureWhenGitRefsAndReleasesApiFail()
    {
        await using var server = new RouteServer();
        server.Map("/info/refs", 500);
        server.Map("/releases", 500);

        var stages = new List<EGitHubReleaseStage>();
        var tag = await GetLatestTag(server, stages, preRelease: true, lockedMaxVersion: null);

        await tag.Should().BeNull();
        await string.Join(",", stages).Should().BeEqualTo("GitRefs,GitRefsFailed,ReleasesApi,ReleasesApiFailed");
    }

    [Test]
    public async Task GetLatestTag_UsesGitRefsWhenVersionIsLockedWithoutPrerelease()
    {
        await using var server = new RouteServer();
        server.Map("/releases", 500);
        server.Map("/info/refs", 200);

        var stages = new List<EGitHubReleaseStage>();
        var tag = await GetLatestTag(server, stages, preRelease: false, lockedMaxVersion: new SemanticVersion(1, 0, 0));

        await tag.Should().BeNull();
        await string.Join(",", stages).Should().BeEqualTo("GitRefs,GitRefsFailed,ReleasesApi,ReleasesApiFailed");
    }

    [Test]
    public async Task SelectTag_ShouldIgnoreRollingSnapshotTagDuringNormalPreReleaseSelection()
    {
        var releases = new List<GitHubRelease>
        {
            new() { TagName = "snapshot", Prerelease = true, Draft = false },
            new() { TagName = "8.0.6", Prerelease = true, Draft = false },
            new() { TagName = "7.24.4", Prerelease = false, Draft = false },
        };

        await GitHubReleaseSelector.SelectTag(releases, preRelease: true, lockedMaxVersion: null).Should().BeEqualTo("8.0.6");
        await GitHubReleaseSelector.SelectTag(releases, preRelease: false, lockedMaxVersion: null).Should().BeEqualTo("7.24.4");
    }

    [Test]
    public async Task GetSnapshotReleaseAsync_ShouldResolveCommitShaFromGitRefsAndFallbackToReleasesApi()
    {
        const string expectedSha = "72bd470d23e2243ad209e61769f64e00fae94b1c";

        // 1. Primary channel: git info/refs + HEAD /tag/snapshot
        await using (var server1 = new RouteServer())
        {
            var pktLine = $"003f{expectedSha} refs/tags/snapshot\n0000";
            server1.Map("/info/refs", 200, pktLine);
            server1.Map("/tag/snapshot", 200);

            await CertPemManager.Instance.Init(new Config { GuiItem = new GUIItem() });
            using var downloadService = new DownloadService();
            var source = new GitHubReleaseSource(downloadService);
            var coreInfo = new CoreInfo
            {
                CoreType = ECoreType.v2rayN,
                Url = server1.Url,
                ReleaseApiUrl = $"{server1.Url}/releases",
                GitInfoRefsUrl = $"{server1.Url}/info/refs",
            };

            var (exists, sha) = await source.GetSnapshotReleaseAsync(coreInfo);
            await exists.Should().BeTrue();
            await sha.Should().BeEqualTo(expectedSha);
        }

        // 2. Fallback channel: Releases API body with SnapshotCommit marker
        await using (var server2 = new RouteServer())
        {
            server2.Map("/info/refs", 500);
            server2.Map("/releases", 200, $$"""
                [
                  {
                    "tag_name": "snapshot",
                    "prerelease": true,
                    "draft": false,
                    "body": "Rolling build\n- SnapshotCommit: {{expectedSha}}\n"
                  }
                ]
                """);

            using var downloadService = new DownloadService();
            var source = new GitHubReleaseSource(downloadService);
            var coreInfo = new CoreInfo
            {
                CoreType = ECoreType.v2rayN,
                Url = server2.Url,
                ReleaseApiUrl = $"{server2.Url}/releases",
                GitInfoRefsUrl = $"{server2.Url}/info/refs",
            };

            var (exists, sha) = await source.GetSnapshotReleaseAsync(coreInfo);
            await exists.Should().BeTrue();
            await sha.Should().BeEqualTo(expectedSha);
        }

        await UpdateService.IsSameCommitSha("72bd470d", expectedSha).Should().BeTrue();
        await UpdateService.IsSameCommitSha("84c56bfe", expectedSha).Should().BeFalse();

        var shortVer = Utils.GetVersion(false);
        var fullVer = Utils.GetVersion(true);
        await shortVer.Should().BeEqualTo($"{Global.AppName}/{Utils.GetVersionInfo()}");
        var localSha = Utils.GetBuildCommitSha();
        if (!string.IsNullOrEmpty(localSha))
        {
            var shortLocal = localSha.Length > 8 ? localSha[..8] : localSha;
            await fullVer.Contains($"({shortLocal})", StringComparison.Ordinal).Should().BeTrue();
        }
    }

    private static async Task<string?> GetLatestTag(RouteServer server, List<EGitHubReleaseStage> stages,
        bool preRelease, SemanticVersion? lockedMaxVersion)
    {
        await CertPemManager.Instance.Init(new Config { GuiItem = new GUIItem() });
        using var downloadService = new DownloadService();
        var source = new GitHubReleaseSource(downloadService, progress =>
        {
            stages.Add(progress.Stage);
            return Task.CompletedTask;
        });
        var coreInfo = new CoreInfo
        {
            CoreType = ECoreType.Xray,
            Url = server.Url,
            ReleaseApiUrl = $"{server.Url}/releases",
            GitInfoRefsUrl = $"{server.Url}/info/refs",
            LockedMaxVersion = lockedMaxVersion,
        };

        return await source.GetLatestTag(coreInfo, preRelease).WaitAsync(TimeSpan.FromSeconds(30));
    }

    private sealed class RouteServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cancellation = new();
        private readonly Task _serverTask;
        private readonly Dictionary<string, (int Status, string Body, string? Location)> _routes = new(StringComparer.Ordinal);

        public RouteServer()
        {
            _listener.Start();
            Url = $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";
            _serverTask = ServeAsync();
        }

        public string Url { get; }

        public void Map(string path, int status, string body = "", string? location = null)
        {
            _routes[path] = (status, body, location);
        }

        private async Task ServeAsync()
        {
            var cancellationToken = _cancellation.Token;
            while (!cancellationToken.IsCancellationRequested)
            {
                using var client = await _listener.AcceptTcpClientAsync(cancellationToken);
                await using var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.UTF8, leaveOpen: true);
                var requestLine = await reader.ReadLineAsync(cancellationToken);
                if (requestLine == null)
                {
                    continue;
                }
                while (await reader.ReadLineAsync(cancellationToken) is { Length: > 0 })
                {
                }

                var parts = requestLine.Split(' ');
                var method = parts[0];
                var path = parts.Length > 1 ? parts[1] : "/";
                var queryIndex = path.IndexOf('?');
                if (queryIndex >= 0)
                {
                    path = path[..queryIndex];
                }

                var route = _routes.TryGetValue(path, out var mapped)
                    ? mapped
                    : (Status: 404, Body: string.Empty, Location: null);
                var payload = Encoding.UTF8.GetBytes(method == "HEAD" ? string.Empty : route.Body);
                var builder = new StringBuilder()
                    .Append($"HTTP/1.1 {route.Status} Status\r\n")
                    .Append($"Content-Length: {Encoding.UTF8.GetByteCount(route.Body)}\r\n");
                if (route.Location != null)
                {
                    builder.Append($"Location: {route.Location}\r\n");
                }
                builder.Append("Connection: close\r\n\r\n");

                await stream.WriteAsync(Encoding.UTF8.GetBytes(builder.ToString()), cancellationToken);
                await stream.WriteAsync(payload, cancellationToken);
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _cancellation.CancelAsync();
            _listener.Stop();
            try
            {
                await _serverTask;
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                _cancellation.Dispose();
            }
        }
    }
}
