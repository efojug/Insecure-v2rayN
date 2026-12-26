namespace ServiceLib.Services.GitHub;

/// <summary>
///     Discovers the latest release tag of a core on GitHub: releases/latest redirect, releases API or the git references.
/// </summary>
public partial class GitHubReleaseSource(DownloadService downloadService, Func<GitHubReleaseProgress, Task>? progressFunc = null)
{
    public const string SnapshotTag = "snapshot";

    [GeneratedRegex(@"SnapshotCommit:\s*(?<sha>[0-9a-fA-F]{7,40})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SnapshotCommitRegex();

    public async Task<(bool Exists, string? CommitSha)> GetSnapshotReleaseAsync(CoreInfo coreInfo, CancellationToken cancellationToken = default)
    {
        await Report(coreInfo, EGitHubReleaseStage.GitRefs);
        var refsContent = await downloadService.TryDownloadString(coreInfo.GitInfoRefsUrl, cancellationToken);
        var sha = GitHubRefsParser.TryParseTagCommitSha(refsContent, SnapshotTag);
        if (!string.IsNullOrEmpty(sha))
        {
            try
            {
                using var httpClient = new HttpClient(downloadService.Handler, false);
                using var request = new HttpRequestMessage(HttpMethod.Head, $"{coreInfo.Url}/tag/{SnapshotTag}");
                using var response = await httpClient.SendAsync(request, cancellationToken);
                if (response.IsSuccessStatusCode)
                {
                    return (true, sha);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // Fall through to Releases API
            }
        }

        await Report(coreInfo, EGitHubReleaseStage.ReleasesApi);
        var apiJson = await downloadService.TryDownloadString(coreInfo.ReleaseApiUrl, cancellationToken);
        if (!apiJson.IsNullOrEmpty())
        {
            var releases = JsonUtils.Deserialize<List<GitHubRelease>>(apiJson);
            var snap = releases?.FirstOrDefault(r =>
                !r.Draft && string.Equals(r.TagName, SnapshotTag, StringComparison.OrdinalIgnoreCase));
            if (snap is not null)
            {
                var bodyMatch = SnapshotCommitRegex().Match(snap.Body ?? string.Empty);
                if (bodyMatch.Success)
                {
                    return (true, bodyMatch.Groups["sha"].Value.ToLowerInvariant());
                }

                var commitish = snap.TargetCommitish?.Trim();
                if (!string.IsNullOrEmpty(commitish) && commitish.Length >= 7 && commitish.All(Uri.IsHexDigit))
                {
                    return (true, commitish.ToLowerInvariant());
                }

                return (true, null);
            }
        }

        return (false, null);
    }

    public async Task<string?> GetLatestTag(CoreInfo coreInfo, bool preRelease, CancellationToken cancellationToken = default)
    {
        if (preRelease || coreInfo.LockedMaxVersion != null)
        {
            await Report(coreInfo, EGitHubReleaseStage.GitRefs);

            var tagName = await GetTagViaGitRefs(coreInfo, cancellationToken);
            if (!string.IsNullOrEmpty(tagName))
            {
                return tagName;
            }

            await Report(coreInfo, EGitHubReleaseStage.GitRefsFailed);
            await Report(coreInfo, EGitHubReleaseStage.ReleasesApi);

            tagName = await GetTagViaReleasesApi(coreInfo, preRelease, cancellationToken);
            if (!string.IsNullOrEmpty(tagName))
            {
                return tagName;
            }

            await Report(coreInfo, EGitHubReleaseStage.ReleasesApiFailed);
            return null;
        }

        await Report(coreInfo, EGitHubReleaseStage.LatestRedirect);
        return await GetTagViaLatestRedirect(coreInfo, cancellationToken);
    }

    private async Task Report(CoreInfo coreInfo, EGitHubReleaseStage stage)
    {
        if (progressFunc == null)
        {
            return;
        }
        await progressFunc(new GitHubReleaseProgress { CoreType = coreInfo.CoreType, Stage = stage });
    }

    private async Task<string?> GetTagViaLatestRedirect(CoreInfo coreInfo, CancellationToken cancellationToken)
    {
        var url = $"{coreInfo.Url}/latest";
        var lastUrl = await downloadService.GetFinalUrlAsync(url, cancellationToken);
        return lastUrl?.Split("/tag/").LastOrDefault();
    }

    private async Task<string?> GetTagViaReleasesApi(CoreInfo coreInfo, bool preRelease, CancellationToken cancellationToken)
    {
        var result = await downloadService.TryDownloadString(coreInfo.ReleaseApiUrl, cancellationToken);
        if (result.IsNullOrEmpty())
        {
            return null;
        }

        var releases = JsonUtils.Deserialize<List<GitHubRelease>>(result);
        return GitHubReleaseSelector.SelectTag(releases, preRelease, coreInfo.LockedMaxVersion);
    }

    private async Task<string?> GetTagViaGitRefs(CoreInfo coreInfo, CancellationToken cancellationToken)
    {
        var result = await downloadService.TryDownloadString(coreInfo.GitInfoRefsUrl, cancellationToken);
        if (result.IsNullOrEmpty())
        {
            return null;
        }

        var tags = GitHubRefsParser.ParseTags(result);
        var lockedMaxVersion = coreInfo.LockedMaxVersion ?? new SemanticVersion(int.MaxValue, int.MaxValue, int.MaxValue);
        var sortedTags = tags
            .Select(tag => new { Tag = tag, IsValid = SemanticVersion.TryParse(tag, out var v), Version = v })
            .Where(x => x.IsValid && x.Version <= lockedMaxVersion)
            .OrderByDescending(x => x.Version)
            .Select(x => x.Tag)
            .ToList();

        // TODO: anit-pattern for now
        using var httpClient = new HttpClient(downloadService.Handler, false);
        foreach (var tag in sortedTags)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Head, $"{coreInfo.Url}/tag/{tag}");
                using var response = await httpClient.SendAsync(request, cancellationToken);
                if (response.IsSuccessStatusCode)
                {
                    return tag;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // Ignore
            }
        }
        return null;
    }
}
