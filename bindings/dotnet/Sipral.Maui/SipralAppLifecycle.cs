// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Maui.Hosting;
using Microsoft.Maui.LifecycleEvents;
using Microsoft.Maui.Storage;

namespace Sipral;

/// <summary>
/// Ties a stack to the application's own lifecycle on iOS and Android.
/// A kept account's registration is written down (<see cref="Account.Freeze"/>)
/// in the platform's secure storage (the Keychain, the Android Keystore)
/// each time its registrar grants it, and removed when the registrar
/// refuses it or the application gives it up: a process a push started is
/// ended with no move to the background, and what it leaves must be the
/// sequence number its registrar last saw, or the next process would send
/// one the registrar already holds and be refused (RFC 3261 section 10.3).
/// So an account is kept (<see cref="Keep"/>, <see cref="RestoreAsync"/>)
/// before it registers. Moving to the background writes every kept account
/// down again and calls <see cref="SipralStack.Suspending"/>;
/// coming back calls <see cref="SipralStack.Resumed"/>. When the operating
/// system ended the process meanwhile, <see cref="RestoreAsync"/> carries the
/// registration into the new one with <see cref="Account.Thaw"/>, without a
/// full handshake (<c>docs/16-lifecycle.md</c>).
/// <para>
/// Secure storage is reached only from a writer of the lifecycle's own,
/// never from the thread that called: over the Android Keystore it can wait
/// seconds while the Keystore is busy, and on the main thread that is an
/// application not responding. A registration is frozen where it is asked
/// for and handed over; records for one key that arrive while the writer is
/// busy are merged into the last of them. A write the storage refuses is
/// told to <see cref="StorageFailed"/> and tried again after 1, 2, 4, 8, 16
/// and 32 seconds, and after that with the next record handed over;
/// meanwhile <see cref="RestoreAsync"/> reads the record still waiting.
/// </para>
/// </summary>
public sealed class SipralAppLifecycle
{
    private const string KeyPrefix = "sipral.registration.";
    private static readonly int[] RetrySeconds = [1, 2, 4, 8, 16, 32];
    private readonly object _gate = new();
    private readonly Dictionary<string, Account> _kept = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string?> _pending = new(StringComparer.Ordinal);
    // the batch the writer is putting into storage right now: still what
    // RestoreAsync reads, until storage has it
    private Dictionary<string, string?> _writing = new(StringComparer.Ordinal);
    private bool _draining;
    private int _retries;
    private SipralStack? _stack;

    /// <summary>Raised on the way into the background, with what was
    /// standing when the stack was told.</summary>
    public event Action<SipralSuspending>? Suspended;

    /// <summary>Raised on the way into the background for each kept account
    /// whose registration was written down, with its key, before
    /// <see cref="Suspended"/>.</summary>
    public event Action<string>? Frozen;

    /// <summary>Raised on the way back, once the stack has been told with
    /// <see cref="SipralStack.Resumed"/>.</summary>
    public event Action? Resumed;

    /// <summary>Raised when a registration could not be written down (on
    /// the writer) or read back; the stack itself carries on either way.</summary>
    public event Action<Exception>? StorageFailed;

    /// <summary>The stack the lifecycle is applied to; <see langword="null"/>
    /// until the application has made one, and again after disposing it.</summary>
    public SipralStack? Stack
    {
        get { lock (_gate) { return _stack; } }
        set
        {
            SipralStack? previous;
            lock (_gate)
            {
                previous = _stack;
                _stack = value;
            }
            if (ReferenceEquals(previous, value))
            {
                return;
            }
            if (previous is not null)
            {
                previous.EventReceived -= RegistrationChanged;
            }
            if (value is not null)
            {
                value.EventReceived += RegistrationChanged;
            }
        }
    }

    /// <summary>Writes <paramref name="account"/>'s registration down under
    /// <paramref name="key"/> each time its registrar grants it and on every
    /// move to the background, and removes it when it fails or is given up.
    /// The key names the account across processes, so it must not change
    /// between runs.</summary>
    public void Keep(Account account, string key)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentException.ThrowIfNullOrEmpty(key);
        lock (_gate)
        {
            _kept[key] = account;
        }
    }

    /// <summary>Stops writing the account under <paramref name="key"/> down
    /// and removes what was written: call it when the account is removed.</summary>
    public void Forget(string key)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);
        lock (_gate)
        {
            _kept.Remove(key);
        }
        Hand(KeyPrefix + key, null);
    }

    /// <summary>Reads back what was written under <paramref name="key"/> onto
    /// <paramref name="account"/>, just added and not yet registered, and
    /// keeps it from then on. <see langword="false"/> when nothing usable was
    /// there: the application then calls <see cref="Account.Register"/>.</summary>
    public async Task<bool> RestoreAsync(Account account, string key)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentException.ThrowIfNullOrEmpty(key);
        Keep(account, key);
        var storeKey = KeyPrefix + key;
        string? stored;
        bool waiting;
        lock (_gate)
        {
            waiting = _pending.TryGetValue(storeKey, out stored) || _writing.TryGetValue(storeKey, out stored);
        }
        if (!waiting)
        {
            try
            {
                stored = await Task.Run(() => SecureStorage.Default.GetAsync(storeKey)).ConfigureAwait(false);
            }
            catch (Exception failed)
            {
                StorageFailed?.Invoke(failed);
                return false;
            }
        }
        if (!SnapshotRecord.TryRead(stored, out var writtenAtMs, out var snapshot))
        {
            return false;
        }
        var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var asleepMs = nowMs > writtenAtMs ? (ulong)(nowMs - writtenAtMs) : 0;
        try
        {
            account.Thaw(snapshot, asleepMs);
            return true;
        }
        catch (SipralException refused)
        {
            StorageFailed?.Invoke(refused);
            Hand(storeKey, null);
            return false;
        }
    }

    /// <summary>Waits until every record handed over is in secure storage,
    /// or <paramref name="timeout"/> has passed; <see langword="true"/> when
    /// nothing is left waiting. It blocks the calling thread, so not the
    /// main one.</summary>
    public bool AwaitWritten(TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        lock (_gate)
        {
            while (_pending.Count > 0 || _draining)
            {
                var left = deadline - DateTime.UtcNow;
                if (left <= TimeSpan.Zero || !Monitor.Wait(_gate, left))
                {
                    return _pending.Count == 0 && !_draining;
                }
            }
        }
        return true;
    }

    internal void EnteredBackground()
    {
        SipralStack? stack;
        List<KeyValuePair<string, Account>> kept;
        lock (_gate)
        {
            stack = _stack;
            kept = new List<KeyValuePair<string, Account>>(_kept);
        }
        if (stack is null)
        {
            return;
        }
        // written down first: once told it is suspending, the stack no longer
        // counts a registration as bound, and there would be nothing to keep
        var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        foreach (var (key, account) in kept)
        {
            Write(key, account, nowMs);
        }
        Suspended?.Invoke(stack.Suspending());
    }

    // A kept account's registration changed: written down when its registrar
    // granted it, removed when it failed or was given up. It is the account
    // as it stands now that decides, and one found with no binding to write
    // keeps what is written: a move to the background wrote it down and then
    // it stopped counting as bound.
    private void RegistrationChanged(object? sender, SipralEventArgs raised)
    {
        if (raised.Kind != SipralEventKind.RegistrationChanged)
        {
            return;
        }
        string? key = null;
        Account? account = null;
        lock (_gate)
        {
            if (!ReferenceEquals(sender, _stack))
            {
                return;
            }
            foreach (var (keptKey, kept) in _kept)
            {
                if (kept.Handle == raised.Account)
                {
                    key = keptKey;
                    account = kept;
                    break;
                }
            }
        }
        if (key is null || account is null)
        {
            return;
        }
        SipralRegistrationState state;
        try
        {
            state = account.RegistrationState();
        }
        catch (SipralException)
        {
            // the account went with its stack
            return;
        }
        switch (state)
        {
            case SipralRegistrationState.Registered:
                Write(key, account, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), intoBackground: false);
                break;
            case SipralRegistrationState.Failed:
            case SipralRegistrationState.Unregistered:
                Hand(KeyPrefix + key, null);
                break;
        }
    }

    internal void EnteredForeground()
    {
        if (Stack is { } stack)
        {
            stack.Resumed();
            Resumed?.Invoke();
        }
    }

    // With no binding to freeze, what is written goes only when the
    // registration is over: in the background, and from a resume to the
    // registrar's answer, the stack counts none as bound and the record is
    // still the one to keep. Frozen is raised only into the background.
    private void Write(string key, Account account, long nowMs, bool intoBackground = true)
    {
        byte[] snapshot;
        try
        {
            snapshot = account.Freeze();
        }
        catch (SipralException refused) when (refused.Status == SipralStatus.WrongState)
        {
            if (IsOver(account))
            {
                Hand(KeyPrefix + key, null);
            }
            return;
        }
        catch (SipralException refused)
        {
            StorageFailed?.Invoke(refused);
            return;
        }
        // the platform grants a moment on the way into the background, and a
        // write it cuts short leaves the previous snapshot, which
        // RestoreAsync then reads as older
        Hand(KeyPrefix + key, SnapshotRecord.Write(nowMs, snapshot));
        if (intoBackground)
        {
            Frozen?.Invoke(key);
        }
    }

    private static bool IsOver(Account account)
    {
        try
        {
            return account.RegistrationState()
                is SipralRegistrationState.Failed or SipralRegistrationState.Unregistered;
        }
        catch (SipralException)
        {
            // the account went with its stack
            return false;
        }
    }

    /// <summary><paramref name="record"/> (<see langword="null"/>: a removal)
    /// is what <paramref name="storeKey"/> should hold; the writer takes it,
    /// merged with any other still waiting for the same key.</summary>
    private void Hand(string storeKey, string? record)
    {
        lock (_gate)
        {
            _pending[storeKey] = record;
            if (_draining)
            {
                return;
            }
            _draining = true;
            _retries = 0;
        }
        _ = Task.Run(DrainAsync);
    }

    /// <summary>On the writer: everything waiting, into secure storage; what
    /// it refuses waits again, unless a newer record for its key came
    /// meanwhile.</summary>
    private async Task DrainAsync()
    {
        while (true)
        {
            Dictionary<string, string?> batch;
            lock (_gate)
            {
                if (_pending.Count == 0)
                {
                    _draining = false;
                    Monitor.PulseAll(_gate);
                    return;
                }
                batch = new Dictionary<string, string?>(_pending, StringComparer.Ordinal);
                _pending.Clear();
                _writing = batch;
            }
            var refused = new Dictionary<string, string?>(StringComparer.Ordinal);
            foreach (var (storeKey, record) in batch)
            {
                try
                {
                    if (record is null)
                    {
                        SecureStorage.Default.Remove(storeKey);
                    }
                    else
                    {
                        await SecureStorage.Default.SetAsync(storeKey, record).ConfigureAwait(false);
                    }
                }
                catch (Exception failed)
                {
                    refused[storeKey] = record;
                    // the application's own: a handler that throws, as one touching a label off
                    // the UI thread does, must not leave the writer claimed with nothing running
                    try
                    {
                        StorageFailed?.Invoke(failed);
                    }
                    catch (Exception)
                    {
                    }
                }
            }
            lock (_gate)
            {
                _writing = new Dictionary<string, string?>(StringComparer.Ordinal);
            }
            if (refused.Count == 0)
            {
                continue;
            }
            int delay;
            lock (_gate)
            {
                foreach (var (storeKey, record) in refused)
                {
                    _pending.TryAdd(storeKey, record);
                }
                if (_retries >= RetrySeconds.Length)
                {
                    // given up for now: the next record handed over tries
                    // everything still waiting again
                    _draining = false;
                    Monitor.PulseAll(_gate);
                    return;
                }
                delay = RetrySeconds[_retries++];
            }
            await Task.Delay(TimeSpan.FromSeconds(delay)).ConfigureAwait(false);
        }
    }
}

/// <summary>Registers <see cref="SipralAppLifecycle"/> with a MAUI application.</summary>
public static class SipralMauiAppBuilderExtensions
{
    /// <summary>
    /// Adds one <see cref="SipralAppLifecycle"/> to the services and wires it
    /// to the platform: on iOS to entering the background and the
    /// foreground, on Android to the activity stopping and starting. Assign
    /// its <see cref="SipralAppLifecycle.Stack"/> once a stack exists.
    /// </summary>
    public static MauiAppBuilder UseSipral(this MauiAppBuilder builder, out SipralAppLifecycle lifecycle)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var wired = new SipralAppLifecycle();
        lifecycle = wired;
        builder.Services.AddSingleton(wired);
        builder.ConfigureLifecycleEvents(events =>
        {
#if IOS
            events.AddiOS(ios => ios
                .DidEnterBackground(_ => wired.EnteredBackground())
                .WillEnterForeground(_ => wired.EnteredForeground()));
#elif ANDROID
            events.AddAndroid(android => android
                .OnStop(_ => wired.EnteredBackground())
                .OnRestart(_ => wired.EnteredForeground()));
#endif
        });
        return builder;
    }
}

/// <summary>What is stored per account: when it was written, in Unix
/// milliseconds, and the opaque snapshot, as one Base64 text.</summary>
internal static class SnapshotRecord
{
    internal static string Write(long writtenAtMs, byte[] snapshot)
    {
        var record = new byte[8 + snapshot.Length];
        BitConverter.TryWriteBytes(record.AsSpan(0, 8), writtenAtMs);
        snapshot.CopyTo(record, 8);
        return Convert.ToBase64String(record);
    }

    internal static bool TryRead(string? stored, out long writtenAtMs, out byte[] snapshot)
    {
        writtenAtMs = 0;
        snapshot = Array.Empty<byte>();
        if (string.IsNullOrEmpty(stored))
        {
            return false;
        }
        byte[] record;
        try
        {
            record = Convert.FromBase64String(stored);
        }
        catch (FormatException)
        {
            return false;
        }
        if (record.Length <= 8)
        {
            return false;
        }
        writtenAtMs = BitConverter.ToInt64(record, 0);
        snapshot = record[8..];
        return true;
    }
}
