using Harpo.Data;
using Microsoft.EntityFrameworkCore;

namespace Harpo.Services;

public sealed record IconSummary(Guid Id, string Name, string CreatedBy, int SizeBytes, string ContentType, string MatchUrls)
{
    public string Reference => CustomIcon.ReferencePrefix + Id.ToString("N");
}

public class IconOptions
{
    /// <summary>
    /// Directory scanned for catalogue icons at startup and on demand ("server-level"
    /// management: mount a folder of images into the container). Empty = disabled.
    /// A file named like a hostname ("gitlab.com.png") is auto-attributed to it.
    /// </summary>
    public string ImportPath { get; set; } = "";
}

/// <summary>
/// The custom icon catalogue. Any authenticated user may add icons (like
/// creating groups); site admins curate. Uploads are strictly validated:
/// size-capped, content-type allow-listed, and magic-byte checked, because
/// these bytes are later served back to every user's browser.
/// </summary>
public class IconService
{
    private static readonly Dictionary<string, byte[][]> AllowedTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["image/png"] = [[0x89, 0x50, 0x4E, 0x47]],
        ["image/jpeg"] = [[0xFF, 0xD8, 0xFF]],
        ["image/gif"] = ["GIF8"u8.ToArray()],
        ["image/webp"] = ["RIFF"u8.ToArray()],
        ["image/svg+xml"] = [], // textual; checked separately
    };

    private static readonly Dictionary<string, string> ExtensionTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        [".png"] = "image/png",
        [".jpg"] = "image/jpeg",
        [".jpeg"] = "image/jpeg",
        [".gif"] = "image/gif",
        [".webp"] = "image/webp",
        [".svg"] = "image/svg+xml",
    };

    /// <summary>Identity for server-imported icons in CreatedBy and the audit trail.</summary>
    public static readonly UserContext ServerUser = new("server", "Server import", IsSiteAdmin: true);

    private readonly IDbContextFactory<HarpoDbContext> _dbFactory;
    private readonly TimeProvider _time;
    private readonly AuditService _audit;
    private readonly Microsoft.Extensions.Options.IOptions<IconOptions> _options;
    private readonly ILogger<IconService> _logger;
    private readonly SessionService _sessions;

    public IconService(
        IDbContextFactory<HarpoDbContext> dbFactory, TimeProvider time, AuditService audit,
        Microsoft.Extensions.Options.IOptions<IconOptions> options, ILogger<IconService> logger,
        SessionService sessions)
    {
        _dbFactory = dbFactory;
        _time = time;
        _audit = audit;
        _options = options;
        _logger = logger;
        _sessions = sessions;
    }

    public string ImportPath => _options.Value.ImportPath;

    /// <summary>Catalogue listing without image bytes (they load via the /api/icons endpoint).</summary>
    public async Task<List<IconSummary>> GetAllAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        return await db.CustomIcons
            .Where(i => !i.IsDeleted)
            .OrderBy(i => i.Name)
            .Select(i => new IconSummary(i.Id, i.Name, i.CreatedBy, i.Data.Length, i.ContentType, i.MatchUrls))
            .ToListAsync(ct);
    }

    public async Task<(byte[] Data, string ContentType)?> GetDataAsync(Guid id, CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var icon = await db.CustomIcons.SingleOrDefaultAsync(i => i.Id == id && !i.IsDeleted, ct);
        return icon is null ? null : (icon.Data, icon.ContentType);
    }

    public async Task<CustomIcon> AddAsync(
        UserContext user, string name, string contentType, byte[] data, string matchUrls = "",
        Guid? id = null, CancellationToken ct = default)
    {
        name = name.Trim();
        if (name.Length == 0)
        {
            throw new VaultValidationException("The icon needs a name.");
        }
        if (name.Length > 50)
        {
            name = name[..50];
        }
        if (data.Length == 0)
        {
            throw new VaultValidationException("The icon file is empty.");
        }
        if (data.Length > CustomIcon.MaxBytes)
        {
            throw new VaultValidationException(
                $"Icons are capped at {CustomIcon.MaxBytes / 1024} KB — resize the image (small squares around 128px work best).");
        }
        ValidateImage(contentType, data);

        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var icon = new CustomIcon
        {
            Id = id ?? Guid.NewGuid(),
            Name = name,
            ContentType = contentType.ToLowerInvariant(),
            Data = data,
            MatchUrls = IconUrlMatcher.NormalizeHostList(matchUrls),
            CreatedBy = user.Username,
            CreatedAtUtc = _time.GetUtcNow().UtcDateTime,
        };
        db.CustomIcons.Add(icon);
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(user, AuditActions.IconAdd, name, detail: $"{data.Length / 1024.0:0.#} KB {contentType}");
        return icon;
    }

    /// <summary>
    /// Imports every image in the configured server folder. Idempotent: each
    /// file's identity is a GUID derived from its content hash, so restarts add
    /// nothing new, the same folder mounted on two sites merges under
    /// replication instead of duplicating, and an icon an admin deleted in the
    /// UI stays deleted (its tombstone carries the same deterministic id).
    /// Returns the number of newly imported icons.
    /// </summary>
    public async Task<int> ImportFromDirectoryAsync(CancellationToken ct = default)
    {
        var path = _options.Value.ImportPath;
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
        {
            return 0;
        }

        var imported = 0;
        string[] files;
        try
        {
            files = Directory.GetFiles(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning("Could not read the icon folder {Path}: {Reason}", path, ex.Message);
            return 0;
        }
        foreach (var file in files.Order(StringComparer.Ordinal))
        {
            var extension = Path.GetExtension(file);
            if (!ExtensionTypes.TryGetValue(extension, out var contentType))
            {
                continue; // not an image file — READMEs etc. are fine to keep in the folder
            }
            try
            {
                var data = await File.ReadAllBytesAsync(file, ct);
                var id = DeterministicGuid.For("custom-icon",
                    Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data)));

                await using (var db = await _dbFactory.CreateDbContextAsync(ct))
                {
                    // Seen before — imported earlier, replicated in, or deliberately
                    // deleted by an admin (tombstone). All mean: leave it alone.
                    if (await db.CustomIcons.AnyAsync(i => i.Id == id, ct))
                    {
                        continue;
                    }
                }

                var name = Path.GetFileNameWithoutExtension(file);
                // Filename-as-hostname convention: "gitlab.com.png" names AND attributes.
                var attributedHost = IconUrlMatcher.ExtractHost(name) ?? "";
                await AddAsync(ServerUser, name, contentType, data, attributedHost, id, ct);
                imported++;
            }
            catch (VaultValidationException ex)
            {
                _logger.LogWarning("Skipping icon file {File}: {Reason}", Path.GetFileName(file), ex.Message);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _logger.LogWarning("Skipping unreadable icon file {File}: {Reason}", Path.GetFileName(file), ex.Message);
            }
        }
        if (imported > 0)
        {
            _logger.LogInformation("Imported {Count} icon(s) from {Path} into the catalogue", imported, path);
        }
        return imported;
    }

    /// <summary>
    /// Edits a catalogue icon (site admins): rename, re-attribute, or both.
    /// Null parameters keep the current value; free-form URL input is
    /// normalized to hostnames. No-op edits record nothing.
    /// </summary>
    public async Task UpdateAsync(
        UserContext user, Guid id, string? name = null, string? matchUrls = null, CancellationToken ct = default)
    {
        if (!user.IsSiteAdmin)
        {
            throw new VaultAccessDeniedException("Only site administrators can edit catalogue icons.");
        }
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var icon = await db.CustomIcons.SingleOrDefaultAsync(i => i.Id == id && !i.IsDeleted, ct)
            ?? throw new VaultNotFoundException("Icon not found.");

        var changes = new List<string>();
        if (name is not null)
        {
            name = name.Trim();
            if (name.Length == 0)
            {
                throw new VaultValidationException("The icon needs a name.");
            }
            if (name.Length > 50)
            {
                name = name[..50];
            }
            if (icon.Name != name)
            {
                changes.Add($"renamed \"{icon.Name}\" → \"{name}\"");
                icon.Name = name;
            }
        }
        if (matchUrls is not null)
        {
            var normalized = IconUrlMatcher.NormalizeHostList(matchUrls);
            if (icon.MatchUrls != normalized)
            {
                changes.Add(normalized.Length == 0 ? "matched URLs cleared" : $"matches: {normalized}");
                icon.MatchUrls = normalized;
            }
        }
        if (changes.Count == 0)
        {
            return;
        }
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(user, AuditActions.IconUpdate, icon.Name, detail: string.Join("; ", changes));
    }

    /// <summary>Site admins curate the catalogue. Entries referencing a deleted icon fall back to the default glyph.</summary>
    public async Task DeleteAsync(UserContext user, Guid id, CancellationToken ct = default)
    {
        if (!user.IsSiteAdmin)
        {
            throw new VaultAccessDeniedException("Only site administrators can remove catalogue icons.");
        }
        await _sessions.RequireLiveAsync(user, ct);
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var icon = await db.CustomIcons.SingleOrDefaultAsync(i => i.Id == id && !i.IsDeleted, ct)
            ?? throw new VaultNotFoundException("Icon not found.");
        icon.IsDeleted = true;
        await db.SaveChangesAsync(ct);
        await _audit.RecordAsync(user, AuditActions.IconDelete, icon.Name);
    }

    /// <summary>How many live entries use each icon (shown before an admin deletes one).</summary>
    public async Task<Dictionary<Guid, int>> GetUsageAsync(CancellationToken ct = default)
    {
        await using var db = await _dbFactory.CreateDbContextAsync(ct);
        var refs = await db.PasswordEntries
            .Where(e => !e.IsDeleted && e.Icon.StartsWith(CustomIcon.ReferencePrefix))
            .Select(e => e.Icon)
            .ToListAsync(ct);
        return refs
            .Select(CustomIcon.ParseReference)
            .Where(id => id is not null)
            .GroupBy(id => id!.Value)
            .ToDictionary(g => g.Key, g => g.Count());
    }

    private static void ValidateImage(string contentType, byte[] data)
    {
        if (!AllowedTypes.TryGetValue(contentType, out var signatures))
        {
            throw new VaultValidationException(
                "Unsupported image type — use PNG, JPEG, GIF, WebP or SVG.");
        }
        if (contentType.Equals("image/svg+xml", StringComparison.OrdinalIgnoreCase))
        {
            var head = System.Text.Encoding.UTF8.GetString(data, 0, Math.Min(data.Length, 512));
            if (!head.Contains("<svg", StringComparison.OrdinalIgnoreCase))
            {
                throw new VaultValidationException("That file does not look like an SVG image.");
            }
            return;
        }
        if (!signatures.Any(sig => data.Length >= sig.Length && data.AsSpan(0, sig.Length).SequenceEqual(sig)))
        {
            throw new VaultValidationException("The file's content does not match its image type.");
        }
        // "RIFF" alone also starts WAV and AVI files; a WebP says so at byte 8.
        if (contentType.Equals("image/webp", StringComparison.OrdinalIgnoreCase) &&
            (data.Length < 12 || !data.AsSpan(8, 4).SequenceEqual("WEBP"u8)))
        {
            throw new VaultValidationException("The file's content does not match its image type.");
        }
    }
}
