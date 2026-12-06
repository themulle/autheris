namespace Autheris.Infrastructure.Security;

public sealed partial class DefaultEnvironmentSecretProvider
{
    private const int MaxLinkHops = 40;

    /// <summary>
    /// Resolves a path component by component in managed code, following every link (including links in intermediate directories) one
    /// hop at a time. Fails closed: a missing component, a link loop or more than <see cref="MaxLinkHops"/> hops returns false.
    /// </summary>
    private static bool TryGetRealPath(string path, out string realPath)
    {
        realPath = string.Empty;
        var full = Path.GetFullPath(path);
        var root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root))
        {
            return false;
        }

        var work = new Stack<string>();
        PushComponents(work, full[root.Length..]);
        var resolved = root;
        var hops = 0;

        while (work.Count > 0)
        {
            var component = work.Pop();
            if (component.Length == 0 || component == ".")
            {
                continue;
            }

            if (component == "..")
            {
                var parent = Path.GetDirectoryName(resolved.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                resolved = string.IsNullOrEmpty(parent) ? root : parent;
                continue;
            }

            var candidate = Path.Combine(resolved, component);
            FileSystemInfo info = Directory.Exists(candidate) ? new DirectoryInfo(candidate) : new FileInfo(candidate);
            var linkTarget = info.LinkTarget;
            if (linkTarget is null)
            {
                if (!info.Exists)
                {
                    return false;
                }

                resolved = candidate;
                continue;
            }

            if (++hops > MaxLinkHops)
            {
                return false;
            }

            if (Path.IsPathRooted(linkTarget))
            {
                var targetRoot = Path.GetPathRoot(linkTarget);
                if (string.IsNullOrEmpty(targetRoot))
                {
                    return false;
                }

                resolved = targetRoot;
                PushComponents(work, linkTarget[targetRoot.Length..]);
            }
            else
            {
                PushComponents(work, linkTarget);
            }
        }

        realPath = resolved;
        return true;
    }

    private static void PushComponents(Stack<string> work, string relative)
    {
        var parts = relative.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar]);
        for (var i = parts.Length - 1; i >= 0; i--)
        {
            work.Push(parts[i]);
        }
    }
}
