namespace ServiceLib.Services.GitHub;

/// <summary>
///     Extracts tag names from the pkt-line payload of the git info/refs endpoint.
/// </summary>
public static class GitHubRefsParser
{
    private const string TargetRefPrefix = "refs/tags/";

    public static List<string> ParseTags(string? content)
    {
        var tags = new List<string>();
        if (content.IsNullOrEmpty())
        {
            return tags;
        }

        var remaining = content.AsSpan();
        ReadOnlySpan<char> targetRefSpan = TargetRefPrefix;

        while (!remaining.IsEmpty)
        {
            var newlineIndex = remaining.IndexOf('\n');
            var line = newlineIndex >= 0
                ? remaining[..newlineIndex]
                : remaining;

            remaining = newlineIndex >= 0
                ? remaining[(newlineIndex + 1)..]
                : ReadOnlySpan<char>.Empty;

            line = line.TrimEnd('\r');

            // flush packet "0000" has no trailing newline, so the next pkt length is glued to this line
            if (line.StartsWith("0000", StringComparison.Ordinal))
            {
                line = line[4..];
            }

            // Remove pkt-line length prefix (4 hex digits)
            if (line.Length <= 4)
            {
                continue;
            }

            var payload = line[4..];
            var spaceIndex = payload.IndexOf(' ');
            if (spaceIndex <= 0)
            {
                continue;
            }

            var refSpan = payload[(spaceIndex + 1)..].Trim();

            // strip the capability list and skip peeled annotated tags
            var nulIndex = refSpan.IndexOf('\0');
            if (nulIndex >= 0)
            {
                refSpan = refSpan[..nulIndex].TrimEnd();
            }
            if (refSpan.EndsWith("^{}", StringComparison.Ordinal))
            {
                continue;
            }

            if (refSpan.StartsWith(targetRefSpan, StringComparison.Ordinal))
            {
                tags.Add(refSpan[targetRefSpan.Length..].ToString());
            }
        }

        return tags;
    }

    public static string? TryParseTagCommitSha(string? content, string tagName)
    {
        if (content.IsNullOrEmpty() || string.IsNullOrWhiteSpace(tagName))
        {
            return null;
        }

        var expectedRef = $"{TargetRefPrefix}{tagName}";
        var expectedPeeledRef = $"{expectedRef}^{{}}";
        string? directSha = null;
        string? peeledSha = null;

        var remaining = content.AsSpan();
        while (!remaining.IsEmpty)
        {
            var newlineIndex = remaining.IndexOf('\n');
            var line = newlineIndex >= 0 ? remaining[..newlineIndex] : remaining;
            remaining = newlineIndex >= 0 ? remaining[(newlineIndex + 1)..] : ReadOnlySpan<char>.Empty;

            line = line.TrimEnd('\r');
            if (line.StartsWith("0000", StringComparison.Ordinal))
            {
                line = line[4..];
            }
            if (line.Length <= 4)
            {
                continue;
            }

            var payload = line[4..];
            var spaceIndex = payload.IndexOf(' ');
            if (spaceIndex <= 0)
            {
                continue;
            }

            var shaSpan = payload[..spaceIndex].Trim();
            var refSpan = payload[(spaceIndex + 1)..].Trim();
            var nulIndex = refSpan.IndexOf('\0');
            if (nulIndex >= 0)
            {
                refSpan = refSpan[..nulIndex].TrimEnd();
            }

            if (shaSpan.Length < 7)
            {
                continue;
            }

            var isHex = true;
            foreach (var ch in shaSpan)
            {
                if (!Uri.IsHexDigit(ch))
                {
                    isHex = false;
                    break;
                }
            }
            if (!isHex)
            {
                continue;
            }

            if (refSpan.Equals(expectedPeeledRef.AsSpan(), StringComparison.Ordinal))
            {
                peeledSha = shaSpan.ToString().ToLowerInvariant();
            }
            else if (refSpan.Equals(expectedRef.AsSpan(), StringComparison.Ordinal))
            {
                directSha = shaSpan.ToString().ToLowerInvariant();
            }
        }

        return peeledSha ?? directSha;
    }
}
