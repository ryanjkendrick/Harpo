using System.Text.RegularExpressions;

namespace Harpo.Backups;

/// <summary>Whether two folders are lost together when a disk is.</summary>
internal static partial class Disks
{
    /// <summary>Asks the system what is mounted where, and not the folders: one on a share that is gone would not answer.</summary>
    public static bool AreSame(string one, string other)
    {
        try
        {
            if (OperatingSystem.IsLinux())
            {
                var mounts = File.ReadAllLines("/proc/self/mountinfo");
                return DiskOf(mounts, one) == DiskOf(mounts, other);
            }
            var roots = DriveInfo.GetDrives().Select(d => (d.RootDirectory.FullName, d.Name)).ToList();
            return Nearest(roots, one) == Nearest(roots, other);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return one == other || one.StartsWith(other + Path.DirectorySeparatorChar, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// The number of the disk, as two volumes of Docker are two mounts of the same one. A line reads
    /// "383 374 254:1 /docker/volumes/x/_data /data rw,…", with a space in a path as \040.
    /// </summary>
    internal static string? DiskOf(IEnumerable<string> mounts, string path) => Nearest(
        mounts.Select(line => line.Split(' ')).Where(fields => fields.Length > 4)
            .Select(fields => (Octal().Replace(fields[4], m => ((char)Convert.ToInt32(m.Groups[1].Value, 8)).ToString()), fields[2])), path);

    private static string? Nearest(IEnumerable<(string Root, string Disk)> mounts, string path)
    {
        var separator = Path.DirectorySeparatorChar;
        return mounts.Where(m => (path + separator).StartsWith(m.Root.TrimEnd(separator) + separator, StringComparison.Ordinal))
            .OrderBy(m => m.Root.Length).LastOrDefault().Disk; // of two at the same place the later one covers the other
    }

    [GeneratedRegex(@"\\([0-7]{3})")]
    private static partial Regex Octal();
}
