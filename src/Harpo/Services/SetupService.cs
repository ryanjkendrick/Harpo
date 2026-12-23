using System.Security.Cryptography;
using System.Text;
using Harpo.Replication;
using Harpo.Security;
using Microsoft.Extensions.Options;

namespace Harpo.Services;

public enum SetupState
{
    /// <summary>The site has accounts, or does not live on them.</summary>
    Done,

    /// <summary>There are none here, but a peer may have some: not known until one has been asked.</summary>
    WaitingForPeer,

    /// <summary>Whoever has the code from the log can create the first site admin.</summary>
    Ready,
}

public class RecoveryOptions
{
    /// <summary>Username of a local account to let back in as a site admin; see <see cref="SetupService"/>.</summary>
    public string RecoverAdmin { get; set; } = "";
}

/// <summary>
/// The two things only someone with access to the server may do: create the first
/// site admin, and let one back in who is locked out. Both need a code that Harpo
/// writes to its log. Otherwise a new server would belong to whoever reached it first.
/// Codes are kept in memory only, so every start makes new ones.
/// </summary>
public sealed class SetupService
{
    // No 0/O, 1/I/L or U: read off a screen and typed.
    private const string Alphabet = "23456789ABCDEFGHJKMNPQRSTVWXYZ";

    private readonly AccountService _accounts;
    private readonly SignInMethods _methods;
    private readonly ReplicationOptions _replication;
    private readonly ReplicationStatusTracker _tracker;
    private readonly LoginThrottle _throttle;
    private readonly ILogger<SetupService> _logger;
    private readonly string _setupCode = NewCode();
    private readonly string _recoveryCode = NewCode();
    private volatile bool _done;
    private volatile bool _recovered;

    public SetupService(
        AccountService accounts, SignInMethods methods, IOptions<ReplicationOptions> replication,
        ReplicationStatusTracker tracker, LoginThrottle throttle, IOptions<RecoveryOptions> recovery,
        ILogger<SetupService> logger)
    {
        _accounts = accounts;
        _methods = methods;
        _replication = replication.Value;
        _tracker = tracker;
        _throttle = throttle;
        _logger = logger;
        RecoverAdmin = LocalAuthenticator.Normalize(recovery.Value.RecoverAdmin);
    }

    /// <summary>The account <c>Auth:RecoverAdmin</c> names, or "".</summary>
    public string RecoverAdmin { get; }

    /// <summary>Set, but of no use: this site does not sign people in with local accounts.</summary>
    public bool RecoveryIsPointless => RecoverAdmin.Length > 0 && !_methods.LocalAccounts;

    /// <summary>Whether this site lives on local accounts and has some, but no site admin who can sign in.</summary>
    public async Task<bool> LacksAdminAsync(CancellationToken ct = default) =>
        _methods.OnlyLocalAccounts && await _accounts.AnyAsync(ct) && !await _accounts.HasAdminAsync(ct);

    /// <summary>On a site that uses only the directory: how many usernames are refused because a local account has them.</summary>
    public Task<int> CountTakenNamesAsync(CancellationToken ct = default) =>
        _methods.LocalAccounts || !_methods.Directory ? Task.FromResult(0) : _accounts.CountNamesAsync(ct);

    /// <summary>Whether the recovery page has anything to offer.</summary>
    public bool CanRecover => _methods.LocalAccounts && RecoverAdmin.Length > 0 && !_recovered;

    internal string SetupCode => _setupCode;
    internal string RecoveryCode => _recoveryCode;

    public async Task<SetupState> GetStateAsync(CancellationToken ct = default)
    {
        if (_done || !_methods.OnlyLocalAccounts)
        {
            return SetupState.Done;
        }
        if (await _accounts.AnyAsync(ct))
        {
            _done = true; // until the next start: the last admin cannot be removed here
            return SetupState.Done;
        }
        // A second site must not get an admin of its own that has nothing to do with the first's.
        var hasPeers = _replication.Enabled && _replication.Peers.Count > 0;
        return hasPeers && !_tracker.All.Any(p => p is { LastSuccessUtc: not null, KnowsAccounts: true })
            ? SetupState.WaitingForPeer
            : SetupState.Ready;
    }

    /// <summary>Creates the first site admin; the result is for signing them in.</summary>
    public async Task<AuthResult> CompleteAsync(
        string code, string username, string displayName, string password, bool confirmNameInUse, string? address,
        CancellationToken ct = default)
    {
        if (await GetStateAsync(ct) != SetupState.Ready)
        {
            throw new VaultValidationException("Harpo has been set up already, or is not ready to be set up yet.");
        }
        RequireCode(code, _setupCode, address);
        var result = await _accounts.CreateFirstAdminAsync(username, displayName, password, confirmNameInUse, ct);
        _done = true;
        return result;
    }

    public async Task RecoverAsync(string code, string password, string? address, CancellationToken ct = default)
    {
        if (!CanRecover)
        {
            throw new VaultValidationException("There is nothing to recover. Set Auth__RecoverAdmin and restart Harpo first.");
        }
        RequireCode(code, _recoveryCode, address);
        await _accounts.RecoverAsync(RecoverAdmin, password, ct);
        _recovered = true;
    }

    private void RequireCode(string given, string expected, string? address)
    {
        var gate = _throttle.Check(address);
        if (!gate.Allowed)
        {
            throw new VaultValidationException(SignInService.TooManyAttempts(gate));
        }
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(Plain(given)), Encoding.UTF8.GetBytes(Plain(expected))))
        {
            _throttle.RecordFailure(address);
            _logger.LogWarning("A wrong setup or recovery code was given from {Address}", address ?? "an unknown address");
            throw new VaultValidationException("That is not the code. Copy the newest one from Harpo's log: every start makes a new code.", "code");
        }
    }

    private static string Plain(string code) =>
        new(code.Where(char.IsLetterOrDigit).Select(char.ToUpperInvariant).ToArray());

    /// <summary>Four groups of five: 98 bits, far beyond guessing.</summary>
    private static string NewCode() =>
        string.Join('-', Enumerable.Range(0, 4).Select(_ => RandomNumberGenerator.GetString(Alphabet, 5)));
}

/// <summary>Writes the setup and recovery codes to the log, the first as soon as setup can go ahead.</summary>
public sealed class SetupCodeLogger(SetupService setup, TimeProvider time, ILogger<SetupCodeLogger> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (setup.CanRecover)
        {
            logger.LogWarning(
                "Auth:RecoverAdmin is set. Whoever opens /recover with this code can give '{User}' a new password and make it a site admin:\n\n"
                + "    {Code}\n\nRemove the setting once you are back in.", setup.RecoverAdmin, setup.RecoveryCode);
        }
        if (setup.RecoveryIsPointless)
        {
            logger.LogWarning("Auth:RecoverAdmin is set but does nothing: this site does not use local accounts (see Auth:Mode and Auth:LocalAccounts).");
        }
        try
        {
            if (await setup.CountTakenNamesAsync(stoppingToken) is > 0 and var taken)
            {
                logger.LogWarning(
                    "{Count} username(s) belong to accounts kept in Harpo, made on another site or before this one used only the directory. "
                    + "Anyone in the directory with one of them is refused here. The Administration page lists them; if no site admin can "
                    + "sign in, set Auth:LocalAccounts to true to let those accounts in here as well.", taken);
            }
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2), time);
            var saidWaiting = false;
            do
            {
                switch (await setup.GetStateAsync(stoppingToken))
                {
                    case SetupState.Done:
                        // Here rather than at the start: the accounts may have come from a peer since.
                        if (!setup.CanRecover && await setup.LacksAdminAsync(stoppingToken))
                        {
                            logger.LogWarning(
                                "This site has accounts, but no site administrator who can sign in. Set Auth:RecoverAdmin to the username of one "
                                + "of them and restart: Harpo then logs a code for making it a site admin with a new password.");
                        }
                        return;
                    case SetupState.Ready:
                        logger.LogWarning(
                            "This site has no accounts yet. Open it in a browser and enter this setup code to create the first site admin:\n\n"
                            + "    {Code}\n\nIt changes at every start.", setup.SetupCode);
                        return;
                    case SetupState.WaitingForPeer when !saidWaiting:
                        saidWaiting = true;
                        logger.LogWarning(
                            "This site has no accounts yet and has replication peers, which may have some. Setup starts once one of them "
                            + "has answered. If this is the first site, start another one or leave its peers out until setup is done.");
                        break;
                }
            } while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException)
        {
        }
    }
}
