// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Sipral;
using Xunit;

namespace Sipral.Tests;

/// <summary>
/// An account on its own connection beside one on the stack's UDP socket,
/// each registering and calling through its own loopback registrar.
/// </summary>
public sealed class AccountStreamTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);
    private const string ServerName = SignallingTests.ServerName;

    private static async Task<bool> Until(Func<bool> condition, double seconds = 10)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(seconds);
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
            {
                return false;
            }
            await Task.Delay(20);
        }
        return true;
    }

    private static Task<bool> Registered(Account account) =>
        Until(() => account.RegistrationState() == SipralRegistrationState.Registered);

    [Fact]
    public async Task AnAccountOverTlsAndOneOverUdpEachReachTheirOwnServer()
    {
        using var udpRegistrar = new ReachabilityTests.Registrar();
        using var certificate = SignallingTests.Good();
        using var tlsRegistrar = new SignallingTests.Registrar(certificate);
        var pin = "sha256 Fingerprint=" + string.Join(":", SHA256.HashData(certificate.RawData).Select(b => b.ToString("X2")));

        // the account's own connection opens even with streamFallback off
        using var stack = new SipralStack(audio: SipralAudio.Application, bindHost: "127.0.0.1", streamFallback: false);
        var wanted = new ConcurrentQueue<SipralTransportWantedEventInfo>();
        stack.EventReceived += (_, args) =>
        {
            if (args.TransportWanted is { } one)
            {
                wanted.Enqueue(one);
            }
        };
        var overUdp = stack.AddAccount("sip:alice@udp.sipral.test", udpRegistrar.Address, registrar: "sip:udp.sipral.test");
        var overTls = stack.AddAccount($"sip:bob@{ServerName}", tlsRegistrar.Address, registrar: $"sip:{ServerName}",
            tlsPin: pin, streamProtocol: SipralTransport.Tls);
        Assert.Equal(SipralTransport.Tls, overTls.StreamProtocol);
        Assert.Equal((SipralTransport)0, overUdp.StreamProtocol);
        overUdp.Register();
        overTls.Register();
        Assert.True(await Registered(overUdp), "the UDP account never registered");
        Assert.True(await Registered(overTls), "the TLS account never registered");

        var asked = Assert.Single(wanted);
        Assert.Equal(SipralTransport.Tls, asked.Protocol);
        Assert.Equal(tlsRegistrar.Address, asked.Destination);
        Assert.Equal(0ul, asked.RequestBytes);
        var (connection, register) = Assert.Single(tlsRegistrar.Registers());
        Assert.StartsWith("SIP/2.0/TLS ", SignallingTests.Header("Via", register));
        Assert.Contains(";transport=tls", SignallingTests.Header("Contact", register));
        Assert.Contains("sip:bob@", register);
        Assert.NotEmpty(udpRegistrar.Registers);
        Assert.All(udpRegistrar.Registers, one => Assert.Contains("sip:alice@", one));

        var first = stack.PlaceCall(overUdp, "sip:carol@udp.sipral.test");
        var second = stack.PlaceCall(overTls, $"sip:dave@{ServerName}");
        try
        {
            Assert.True(await Until(() => udpRegistrar.Received.Any(m => m.StartsWith("INVITE sip:carol@", StringComparison.Ordinal))),
                "the UDP account's call never reached its server");
            Assert.True(await Until(() => tlsRegistrar.Requests().Any(r => r.Message.StartsWith("INVITE sip:dave@", StringComparison.Ordinal))),
                "the TLS account's call never reached its server");
            var invite = tlsRegistrar.Requests().First(r => r.Message.StartsWith("INVITE ", StringComparison.Ordinal));
            Assert.Equal(connection, invite.Connection);
            Assert.StartsWith("SIP/2.0/TLS ", SignallingTests.Header("Via", invite.Message));
            Assert.DoesNotContain(udpRegistrar.Received, m => m.Contains("dave@"));
            Assert.DoesNotContain(tlsRegistrar.Requests(), r => r.Message.Contains("carol@"));
        }
        finally
        {
            first.Close();
            second.Close();
        }
    }

    // A self-signed client certificate naming `user`, with its key.
    private static X509Certificate2 ClientCertificate(string user)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={user}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, critical: false));
        using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pfx), null);
    }

    /// <summary>Two accounts at one server, one name and one pin, each with a
    /// client certificate of its own: a connection presents one, and the
    /// server takes all it carries as from the user it names, so each account
    /// registers over a connection that presented its own.</summary>
    [Fact]
    public async Task AccountsWithCertificatesOfTheirOwnAtOneServerEachPresentTheirOwn()
    {
        using var certificate = SignallingTests.Good();
        using var registrar = new SignallingTests.Registrar(certificate, clientCertificateRequired: true);
        var pin = Convert.ToHexString(SHA256.HashData(certificate.RawData));
        using var theStacks = ClientCertificate("the-stacks");
        using var stack = new SipralStack(audio: SipralAudio.Application, bindHost: "127.0.0.1",
            tlsClientCertificate: new SipralClientCertificate(theStacks));
        var users = new[] { "alice", "bob" };
        var certificates = users.Select(ClientCertificate).ToArray();
        try
        {
            var accounts = users.Zip(certificates, (user, mine) => stack.AddAccount($"sip:{user}@{ServerName}",
                registrar.Address, registrar: $"sip:{ServerName}", tlsPin: pin, streamProtocol: SipralTransport.Tls,
                tlsClientCertificate: new SipralClientCertificate(mine))).ToArray();
            foreach (var account in accounts)
            {
                account.Register();
            }
            foreach (var account in accounts)
            {
                Assert.True(await Registered(account), $"{account.Aor} never registered");
            }
            foreach (var user in users)
            {
                var theirs = registrar.Registers()
                    .Where(one => SignallingTests.Header("From", one.Message)?.Contains($"sip:{user}@") == true)
                    .Select(one => registrar.PresentedOn(one.Connection))
                    .ToList();
                Assert.NotEmpty(theirs);
                Assert.True(theirs.All(one => one == $"CN={user}"),
                    $"{user}'s REGISTER came on a connection that presented {string.Join(", ", theirs)}");
            }
            Assert.Equal(2, registrar.Registers().Select(one => one.Connection).Distinct().Count());
        }
        finally
        {
            foreach (var one in certificates)
            {
                one.Dispose();
            }
        }
    }

    /// <summary>RFC 5922 §7.3: an account located by SRV is held to the SIP
    /// domain it was configured with, not to the address the lookup led
    /// to.</summary>
    [Fact]
    public async Task AnAccountLocatedBySrvIsHeldToItsSipDomainNotTheAddress()
    {
        using var certificate = SignallingTests.Good();
        using var registrar = new SignallingTests.Registrar(certificate);
        var port = registrar.Address.Split(':')[1];
        using var stack = new SipralStack(audio: SipralAudio.Application, bindHost: "127.0.0.1",
            tlsTrust: SipralTlsTrust.OnlyAuthority(certificate),
            resolver: (name, record) => (record, name) switch
            {
                (SipralDnsRecordType.Srv, $"_sips._tcp.{ServerName}") =>
                    new SipralLookup(SipralDnsAnswer.Records, new[] { $"300 10 60 {port} host.sipral.test" }),
                (SipralDnsRecordType.A, "host.sipral.test") =>
                    new SipralLookup(SipralDnsAnswer.Records, new[] { "300 127.0.0.1" }),
                _ => SipralLookup.Nothing,
            });
        var failed = new ConcurrentQueue<string>();
        stack.EventReceived += (_, args) =>
        {
            if (args.TransportFailed is { } one)
            {
                failed.Enqueue(one.Detail ?? "");
            }
        };
        var account = stack.AddAccount($"sip:bob@{ServerName}", registrar: $"sips:{ServerName}",
            serverUri: $"sips:{ServerName}", streamProtocol: SipralTransport.Tls);
        account.Register();
        Assert.True(await Registered(account), $"refused: {string.Join("; ", failed)}");
        Assert.Equal(registrar.Address, account.RegistrarAddress);
    }

    /// <summary>Two accounts whose SIP domains SRV places at one address,
    /// against a server whose certificate names the first domain alone: each
    /// gets a connection checked against its own domain, so the first
    /// registers, the second is refused for the name rather than riding the
    /// first one's connection, and the first goes on working.</summary>
    [Fact]
    public async Task AccountsOfTwoDomainsAtOneAddressAreEachHeldToTheirOwnDomain()
    {
        const string tenant = "tenant.sipral.test";
        using var certificate = SignallingTests.Good();
        using var registrar = new SignallingTests.Registrar(certificate);
        var port = registrar.Address.Split(':')[1];
        using var stack = new SipralStack(audio: SipralAudio.Application, bindHost: "127.0.0.1",
            tlsTrust: SipralTlsTrust.OnlyAuthority(certificate),
            resolver: (name, record) => (record, name) switch
            {
                (SipralDnsRecordType.Srv, $"_sips._tcp.{ServerName}" or $"_sips._tcp.{tenant}") =>
                    new SipralLookup(SipralDnsAnswer.Records, new[] { $"300 10 60 {port} host.sipral.test" }),
                (SipralDnsRecordType.A, "host.sipral.test") =>
                    new SipralLookup(SipralDnsAnswer.Records, new[] { "300 127.0.0.1" }),
                _ => SipralLookup.Nothing,
            });
        var failed = new ConcurrentQueue<SipralTransportFailedEventInfo>();
        var wanted = new ConcurrentQueue<SipralTransportWantedEventInfo>();
        stack.EventReceived += (_, args) =>
        {
            if (args.TransportFailed is { } lost)
            {
                failed.Enqueue(lost);
            }
            if (args.TransportWanted is { } asked)
            {
                wanted.Enqueue(asked);
            }
        };
        var first = stack.AddAccount($"sip:alice@{ServerName}", registrar: $"sips:{ServerName}",
            serverUri: $"sips:{ServerName}", streamProtocol: SipralTransport.Tls);
        first.Register();
        Assert.True(await Registered(first), $"refused: {string.Join("; ", failed.Select(one => one.Detail))}");
        var (connection, _) = Assert.Single(registrar.Registers());

        var second = stack.AddAccount($"sip:bob@{tenant}", registrar: $"sips:{tenant}",
            serverUri: $"sips:{tenant}", streamProtocol: SipralTransport.Tls);
        second.Register();
        Assert.True(await Until(() => !failed.IsEmpty), "the second tenant's connection was never refused");
        var refused = Assert.Single(failed);
        Assert.Equal(SipralTlsFailure.NameMismatch, refused.Tls);
        Assert.Equal(registrar.Address, second.RegistrarAddress);
        Assert.NotEqual(SipralRegistrationState.Registered, second.RegistrationState());
        Assert.DoesNotContain(registrar.Registers(), one => one.Message.Contains("sip:bob@"));
        Assert.Equal(new[] { ServerName, tenant }, wanted.Select(one => one.ServerName).Distinct().OrderBy(one => one));

        var call = stack.PlaceCall(first, $"sip:carol@{ServerName}");
        try
        {
            Assert.True(await Until(() => registrar.Requests().Any(r => r.Message.StartsWith("INVITE sip:carol@", StringComparison.Ordinal))),
                "the first tenant's call never reached its server");
            var invite = registrar.Requests().First(r => r.Message.StartsWith("INVITE ", StringComparison.Ordinal));
            Assert.Equal(connection, invite.Connection);
        }
        finally
        {
            call.Close();
        }
    }

    [Fact]
    public async Task AnAccountOverTcpIsOpenedAgainWhenItsServerDropsTheConnection()
    {
        using var registrar = new SignallingTests.Registrar();
        using var stack = new SipralStack(audio: SipralAudio.Application, bindHost: "127.0.0.1");
        var account = stack.AddAccount($"sip:alice@{ServerName}", registrar.Address, registrar: $"sip:{ServerName}",
            streamProtocol: SipralTransport.Tcp);
        account.Register();
        Assert.True(await Registered(account));
        var (_, register) = Assert.Single(registrar.Registers());
        Assert.StartsWith("SIP/2.0/TCP ", SignallingTests.Header("Via", register));
        Assert.Contains(";transport=tcp", SignallingTests.Header("Contact", register));

        registrar.Drop();
        Assert.True(await Until(() => registrar.Registers().Any(r => r.Connection == 2)),
            "the account did not register again over a new connection");
    }

    [Fact]
    public async Task AnAccountOverAWebSocketAsksForItsResourceAndHost()
    {
        using var server = new SignallingTests.Registrar();
        using var stack = new SipralStack(audio: SipralAudio.Application, bindHost: "127.0.0.1");
        var account = stack.AddAccount($"sip:alice@{ServerName}", server.Address, registrar: $"sip:{ServerName}",
            streamProtocol: SipralTransport.Ws, websocketHost: "pbx.sipral.test", websocketResource: "/sip?tenant=7");
        Assert.Equal(SipralTransport.Ws, account.StreamProtocol);
        account.Register();
        Assert.True(await Until(() => server.Requests().Any(r => r.Message.StartsWith("GET ", StringComparison.Ordinal))),
            "no WebSocket handshake reached the server");
        var handshake = server.Requests().First(r => r.Message.StartsWith("GET ", StringComparison.Ordinal)).Message;
        Assert.StartsWith("GET /sip?tenant=7 HTTP/1.1\r\n", handshake);
        Assert.Equal("pbx.sipral.test", SignallingTests.Header("Host", handshake));
        Assert.Equal("sip", SignallingTests.Header("Sec-WebSocket-Protocol", handshake));

        var refused = Assert.Throws<SipralException>(() => stack.AddAccount("sip:bob@example.com", server.Address,
            streamProtocol: SipralTransport.Tcp, websocketResource: "/ws"));
        Assert.Equal(SipralStatus.InvalidArgument, refused.Status);
    }

    [Fact]
    public void OnlyAStreamOnAStackThatSignalsOverUdpIsTaken()
    {
        using var stack = new SipralStack(audio: SipralAudio.Application, bindHost: "127.0.0.1");
        Assert.Throws<ArgumentException>(() => stack.AddAccount("sip:alice@example.com", "127.0.0.1:5060",
            streamProtocol: SipralTransport.Udp));
    }

    [Fact]
    public void TheSettingsAreReadBackWithTheDefaultsFilledIn()
    {
        using var plain = new SipralStack(audio: SipralAudio.Application, bindHost: "127.0.0.1");
        var defaults = plain.Settings();
        Assert.Equal(SipralTransport.Udp, defaults.Transport);
        Assert.True(defaults.Retransmits);
        Assert.True(defaults.SystemEchoCancellation);
        Assert.False(defaults.PseudonymSalted);
        Assert.False(defaults.DiagnosticTrace);
        Assert.NotEmpty(defaults.SrtpSuites);
        Assert.True(defaults.CodecCount > 0);
        Assert.Null(defaults.RtpPorts);

        using var given = new SipralStack(audio: SipralAudio.Application, bindHost: "127.0.0.1",
            rtpPortMin: 40000, rtpPortMax: 40100,
            srtpSuites: new[] { "AES_CM_128_HMAC_SHA1_32", "AES_CM_128_HMAC_SHA1_80" },
            pseudonymSalt: Enumerable.Repeat((byte)7, 16).ToArray(), diagnosticTrace: true,
            systemEchoCancellation: false);
        var settings = given.Settings();
        Assert.Equal(new[] { SipralSrtpSuite.AesCm32, SipralSrtpSuite.AesCm80 }, settings.SrtpSuites);
        Assert.True(settings.PseudonymSalted);
        Assert.True(settings.DiagnosticTrace);
        Assert.False(settings.SystemEchoCancellation);
        Assert.Equal((40000u, 40100u), settings.RtpPorts);
        given.SetDiagnosticTrace(false);
        Assert.False(given.Settings().DiagnosticTrace);
    }
}
