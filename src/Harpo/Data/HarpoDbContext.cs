using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.Extensions.Options;

namespace Harpo.Data;

public class SiteOptions
{
    /// <summary>Unique, stable identifier for this site (e.g. "london", "sydney").</summary>
    public string SiteId { get; set; } = "default";
}

public class HarpoDbContext : DbContext
{
    // SQLite allows a single writer; one Harpo instance owns each database file.
    // Serializing writes in-process both avoids SQLITE_BUSY churn and makes the
    // read-increment of the site sequence counter race-free.
    private static readonly SemaphoreSlim WriteGate = new(1, 1);

    private readonly TimeProvider _time;
    private readonly string _siteId;

    /// <summary>This site's id, which every row written here carries.</summary>
    internal string SiteId => _siteId;

    public HarpoDbContext(DbContextOptions<HarpoDbContext> options, TimeProvider time, IOptions<SiteOptions> site)
        : base(options)
    {
        _time = time;
        _siteId = site.Value.SiteId;
    }

    public DbSet<Group> Groups => Set<Group>();
    public DbSet<GroupMember> GroupMembers => Set<GroupMember>();
    public DbSet<PasswordEntry> PasswordEntries => Set<PasswordEntry>();
    public DbSet<PasswordRevision> PasswordRevisions => Set<PasswordRevision>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<CustomIcon> CustomIcons => Set<CustomIcon>();
    public DbSet<SiteCounter> SiteCounters => Set<SiteCounter>();
    public DbSet<PeerCursor> PeerCursors => Set<PeerCursor>();
    public DbSet<SiteSetting> SiteSettings => Set<SiteSetting>();
    public DbSet<UserSession> UserSessions => Set<UserSession>();
    public DbSet<ExtensionConnection> ExtensionConnections => Set<ExtensionConnection>();
    public DbSet<Account> Accounts => Set<Account>();
    public DbSet<AccountState> AccountStates => Set<AccountState>();
    public DbSet<AccountPassword> AccountPasswords => Set<AccountPassword>();
    public DbSet<SecondFactor> SecondFactors => Set<SecondFactor>();
    public DbSet<RecoveryCodeSet> RecoveryCodeSets => Set<RecoveryCodeSet>();
    public DbSet<UsedRecoveryCode> UsedRecoveryCodes => Set<UsedRecoveryCode>();
    public DbSet<CodeRemoval> CodeRemovals => Set<CodeRemoval>();
    public DbSet<AccountNotice> AccountNotices => Set<AccountNotice>();
    public DbSet<AccountLink> AccountLinks => Set<AccountLink>();
    public DbSet<AccountCursor> AccountCursors => Set<AccountCursor>();
    public DbSet<SignInLink> SignInLinks => Set<SignInLink>();
    public DbSet<SignInLinkState> SignInLinkStates => Set<SignInLinkState>();
    public DbSet<LinkedAccount> LinkedAccounts => Set<LinkedAccount>();
    public DbSet<SignInProfile> SignInProfiles => Set<SignInProfile>();
    public DbSet<LinkNotice> LinkNotices => Set<LinkNotice>();
    public DbSet<RefusedSignIn> RefusedSignIns => Set<RefusedSignIn>();
    public DbSet<StreamCursor> StreamCursors => Set<StreamCursor>();

    /// <summary>The links that no site admin has removed.</summary>
    public IQueryable<SignInLink> LiveSignInLinks => SignInLinks.Where(l => !SignInLinkStates.Any(s => s.Id == l.Id && s.IsRemoved));

    /// <summary>
    /// Set by the replication engine while applying rows received from a peer, so
    /// their origin stamps are preserved instead of being overwritten with ours.
    /// </summary>
    public bool SuppressReplicationStamping { get; set; }

    private bool _holdsWriteGate;

    /// <summary>
    /// Takes the write gate for a whole read-check-write sequence instead of just
    /// the final save. Until the returned handle is disposed no other writer in
    /// this process can commit, so what this context reads cannot change before
    /// it saves — which is what makes "check an invariant, then write" atomic
    /// (the last-admin rule, a replication merge deciding which row wins).
    /// <see cref="SaveChangesAsync"/> on this context does not re-take the gate.
    /// Don't save through a different context while holding it: that would wait
    /// on the gate forever.
    /// </summary>
    public async Task<IDisposable> BeginExclusiveWriteAsync(CancellationToken cancellationToken = default)
    {
        if (_holdsWriteGate)
        {
            throw new InvalidOperationException("This context already holds the write gate.");
        }
        await WriteGate.WaitAsync(cancellationToken);
        _holdsWriteGate = true;
        return new WriteGateHandle(this);
    }

    private sealed class WriteGateHandle(HarpoDbContext owner) : IDisposable
    {
        private bool _released;

        public void Dispose()
        {
            if (_released)
            {
                return;
            }
            _released = true;
            owner._holdsWriteGate = false;
            WriteGate.Release();
        }
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // Relationships are deliberately not modeled: replication delivers rows in
        // arbitrary order across tables, so the store must tolerate a child row
        // arriving before its parent. Services join explicitly and treat the data
        // as eventually consistent.
        modelBuilder.Entity<Group>(b =>
        {
            b.Ignore(x => x.IsPersonal);
            b.HasIndex(x => x.OwnerUsername);
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<GroupMember>(b =>
        {
            b.HasIndex(x => new { x.GroupId, x.Username }).IsUnique();
            b.HasIndex(x => x.Username);
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<PasswordEntry>(b =>
        {
            // Same column as before notes were encrypted — see the property.
            b.Property(x => x.EncryptedNotes).HasColumnName("Notes");
            b.HasIndex(x => x.GroupId);
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<PasswordRevision>(b =>
        {
            b.HasIndex(x => x.EntryId);
            b.HasIndex(x => x.Fingerprint);
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<AuditEvent>(b =>
        {
            b.HasIndex(x => x.OccurredAtUtc);
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<CustomIcon>(b =>
        {
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<PeerCursor>(b =>
        {
            b.HasKey(x => x.OriginSiteId);
        });

        modelBuilder.Entity<SiteSetting>(b =>
        {
            b.HasKey(x => x.Id);
        });

        modelBuilder.Entity<UserSession>(b =>
        {
            b.HasKey(x => x.Id);
            b.HasIndex(x => x.Username);
        });

        modelBuilder.Entity<ExtensionConnection>(b =>
        {
            b.HasIndex(x => x.SessionId).IsUnique();
            b.HasIndex(x => x.TokenHash).IsUnique();
        });

        modelBuilder.Entity<Account>(b =>
        {
            b.HasIndex(x => x.Username); // not unique: see Account on name clashes
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<AccountState>(b => b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq }));

        modelBuilder.Entity<AccountPassword>(b => b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq }));

        modelBuilder.Entity<SecondFactor>(b => b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq }));

        modelBuilder.Entity<RecoveryCodeSet>(b => b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq }));

        modelBuilder.Entity<UsedRecoveryCode>(b =>
        {
            b.HasIndex(x => x.Username);
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<CodeRemoval>(b =>
        {
            b.HasIndex(x => x.Username);
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<AccountNotice>(b =>
        {
            b.HasIndex(x => x.AccountId);
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<AccountLink>(b => b.HasIndex(x => x.AccountId));

        modelBuilder.Entity<AccountCursor>(b => b.HasKey(x => x.OriginSiteId));

        modelBuilder.Entity<SignInLink>(b =>
        {
            b.HasIndex(x => x.Username); // neither is unique: see SignInLink on clashes
            b.HasIndex(x => new { x.Provider, x.Subject });
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<SignInLinkState>(b => b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq }));

        modelBuilder.Entity<LinkedAccount>(b =>
        {
            b.HasIndex(x => x.Username);
            b.HasIndex(x => x.LinkId);
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<SignInProfile>(b => b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq }));

        modelBuilder.Entity<LinkNotice>(b =>
        {
            b.HasIndex(x => x.Username);
            b.HasIndex(x => new { x.OriginSiteId, x.OriginSeq });
        });

        modelBuilder.Entity<RefusedSignIn>(b => b.HasIndex(x => x.LastAtUtc));

        modelBuilder.Entity<StreamCursor>(b => b.HasKey(x => new { x.Stream, x.OriginSiteId }));
    }

    public override async Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
    {
        var acquired = !_holdsWriteGate;
        if (acquired)
        {
            await WriteGate.WaitAsync(cancellationToken);
        }
        try
        {
            if (!SuppressReplicationStamping)
            {
                await StampLocalWritesAsync(cancellationToken);
            }
            return await base.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            if (acquired)
            {
                WriteGate.Release();
            }
        }
    }

    public override int SaveChanges()
    {
        var acquired = !_holdsWriteGate;
        if (acquired)
        {
            WriteGate.Wait();
        }
        try
        {
            if (!SuppressReplicationStamping)
            {
                StampLocalWritesAsync(CancellationToken.None).GetAwaiter().GetResult();
            }
            return base.SaveChanges();
        }
        finally
        {
            if (acquired)
            {
                WriteGate.Release();
            }
        }
    }

    private async Task StampLocalWritesAsync(CancellationToken cancellationToken)
    {
        var rows = ChangeTracker.Entries()
            .Where(e => e.Entity is IReplicatedRow && e.State is EntityState.Added or EntityState.Modified)
            .Select(e => (Row: (IReplicatedRow)e.Entity, IsEdit: e.State == EntityState.Modified))
            .ToList();
        if (rows.Count == 0)
        {
            return;
        }

        var counter = await SiteCounters.SingleOrDefaultAsync(cancellationToken);
        if (counter is null)
        {
            counter = new SiteCounter { Id = 1, NextSeq = 1 };
            SiteCounters.Add(counter);
        }

        var now = _time.GetUtcNow().UtcDateTime;
        var name = (await Replication.OwnRows.NamesAsync(this, cancellationToken))[^1];
        foreach (var (row, isEdit) in rows)
        {
            row.OriginSiteId = name;
            row.OriginSeq = counter.Take(now);
            // The newest row wins on every site, so an edit must be newer than what
            // it replaces even if that came from a site whose clock is ahead.
            row.UpdatedAtUtc = isEdit && row.UpdatedAtUtc >= now ? row.UpdatedAtUtc.AddTicks(1) : now;
        }
    }
}
