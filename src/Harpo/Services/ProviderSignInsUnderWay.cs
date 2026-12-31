namespace Harpo.Services;

/// <summary>
/// Whether somebody may be signing in through the provider at this moment. Nobody knows who
/// until the provider has said it, so this is about everybody.
/// </summary>
public sealed class ProviderSignInsUnderWay(TimeProvider time)
{
    /// <summary>
    /// How long somebody who was sent to the provider is waited for. It takes a moment while they are
    /// still signed in there. If they have to give a password they get a new session there, which has
    /// nothing to do with the ones that ended.
    /// </summary>
    internal static readonly TimeSpan Quick = TimeSpan.FromSeconds(10);

    private readonly Lock _lock = new();
    private readonly Queue<DateTimeOffset> _there = new();
    private int _back;

    public bool Any
    {
        get
        {
            lock (_lock)
            {
                Forget();
                return _back > 0 || _there.Count > 0;
            }
        }
    }

    /// <summary>A browser is being sent to the provider.</summary>
    public void Started()
    {
        lock (_lock)
        {
            Forget();
            _there.Enqueue(time.GetUtcNow());
        }
    }

    /// <summary>One came back. Whose it is does not show yet, so the longest away counts as back. Dispose the result when they are in or not.</summary>
    public IDisposable Returned()
    {
        lock (_lock)
        {
            _there.TryDequeue(out _);
            _back++;
        }
        return new Visit(this);
    }

    private void Forget()
    {
        while (_there.TryPeek(out var started) && time.GetUtcNow() - started >= Quick)
        {
            _there.Dequeue();
        }
    }

    private sealed class Visit(ProviderSignInsUnderWay all) : IDisposable
    {
        private int _over;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _over, 1) == 0)
            {
                lock (all._lock)
                {
                    all._back--;
                }
            }
        }
    }
}
