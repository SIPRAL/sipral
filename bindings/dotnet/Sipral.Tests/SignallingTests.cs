// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Sipral;
using Xunit;

namespace Sipral.Tests;

/// <summary>
/// SIP over TCP and TLS against a loopback registrar with certificates made
/// here: registration, each <see cref="SipralTlsFailure"/> reason,
/// reconnection, and the INVITE rate presets.
/// </summary>
public sealed class SignallingTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);
    internal const string ServerName = "registrar.sipral.test";

    internal static string? Header(string name, string message) =>
        message.Split("\r\n")
            .FirstOrDefault(line => line.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))
            ?.Split(':', 2)[1].Trim();

    // Self-signed for ServerName, or for whatever `named` puts in its
    // subjectAltName.
    private static X509Certificate2 Certificate(
        DateTimeOffset from, DateTimeOffset until, Action<SubjectAlternativeNameBuilder>? named = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={ServerName}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        (named ?? (builder => builder.AddDnsName(ServerName)))(names);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, critical: false));
        using var made = request.CreateSelfSigned(from, until);
        return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pfx), null);
    }

    internal static X509Certificate2 Good() => Certificate(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

    /// <summary>A loopback registrar answering 200 to every REGISTER, over
    /// TLS when given a certificate, or replying in plain text to a TLS
    /// client.</summary>
    internal sealed class Registrar : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly X509Certificate2? _certificate;
        private readonly X509Certificate2Collection? _intermediates;
        private readonly bool _plainToTls;
        private readonly object _lock = new();
        private readonly List<(int Connection, string Message)> _requests = new();
        private readonly List<TcpClient> _open = new();
        private readonly bool _clientCertificateRequired;
        private readonly Dictionary<int, string> _presented = new();
        private int _connections;

        /// <summary><paramref name="intermediates"/>, when given, are sent
        /// after the certificate in the handshake. With
        /// <paramref name="clientCertificateRequired"/> a TLS client must
        /// present a certificate, any one, whose subject is kept by
        /// connection (<see cref="PresentedOn"/>).</summary>
        public Registrar(X509Certificate2? certificate = null, bool plainToTls = false,
            X509Certificate2Collection? intermediates = null, bool clientCertificateRequired = false)
        {
            _certificate = certificate;
            _intermediates = intermediates;
            _plainToTls = plainToTls;
            _clientCertificateRequired = clientCertificateRequired;
            _listener.Start();
            new Thread(Accept) { IsBackground = true }.Start();
        }

        /// <summary>The subject of the client certificate connection
        /// <paramref name="connection"/> presented, or null.</summary>
        public string? PresentedOn(int connection)
        {
            lock (_lock)
            {
                return _presented.GetValueOrDefault(connection);
            }
        }

        public string Address => $"127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

        public List<(int Connection, string Message)> Requests()
        {
            lock (_lock)
            {
                return _requests.ToList();
            }
        }

        public List<(int Connection, string Message)> Registers()
        {
            lock (_lock)
            {
                return _requests.Where(r => r.Message.StartsWith("REGISTER ", StringComparison.Ordinal)).ToList();
            }
        }

        /// <summary>Drops every connection, as a restart would.</summary>
        public void Drop()
        {
            List<TcpClient> open;
            lock (_lock)
            {
                open = new List<TcpClient>(_open);
                _open.Clear();
            }
            foreach (var client in open)
            {
                client.Dispose();
            }
        }

        private void Accept()
        {
            while (true)
            {
                TcpClient client;
                try
                {
                    client = _listener.AcceptTcpClient();
                }
                catch (Exception ex) when (ex is SocketException or ObjectDisposedException or InvalidOperationException)
                {
                    return;
                }
                var number = Interlocked.Increment(ref _connections);
                new Thread(() => Serve(client, number)) { IsBackground = true }.Start();
            }
        }

        private void Serve(TcpClient client, int number)
        {
            Stream stream = client.GetStream();
            try
            {
                if (_plainToTls)
                {
                    stream.ReadAtLeast(new byte[4096], 1, throwOnEndOfStream: false);
                    stream.Write(Encoding.UTF8.GetBytes("SIP/2.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n"));
                    client.Dispose();
                    return;
                }
                if (_certificate is not null)
                {
                    var tls = new SslStream(stream);
                    if (_clientCertificateRequired)
                    {
                        tls.AuthenticateAsServer(new SslServerAuthenticationOptions
                        {
                            ServerCertificate = _certificate,
                            ClientCertificateRequired = true,
                            RemoteCertificateValidationCallback = (_, presented, _, _) => presented is not null,
                        });
                        lock (_lock)
                        {
                            _presented[number] = tls.RemoteCertificate!.Subject;
                        }
                    }
                    else if (_intermediates is null)
                    {
                        tls.AuthenticateAsServer(_certificate);
                    }
                    else
                    {
                        tls.AuthenticateAsServer(new SslServerAuthenticationOptions
                        {
                            ServerCertificateContext =
                                SslStreamCertificateContext.Create(_certificate, _intermediates, offline: true),
                        });
                    }
                    stream = tls;
                }
                lock (_lock)
                {
                    _open.Add(client);
                }
                var held = string.Empty;
                var buffer = new byte[65536];
                while (true)
                {
                    var read = stream.Read(buffer, 0, buffer.Length);
                    if (read == 0)
                    {
                        break;
                    }
                    held += Encoding.UTF8.GetString(buffer, 0, read);
                    while (held.IndexOf("\r\n\r\n", StringComparison.Ordinal) is var end and >= 0)
                    {
                        var head = held[..end];
                        var length = int.Parse(Header("Content-Length", head) ?? "0");
                        if (held.Length < end + 4 + length)
                        {
                            break;
                        }
                        var message = held[..(end + 4 + length)];
                        held = held[(end + 4 + length)..];
                        lock (_lock)
                        {
                            _requests.Add((number, message));
                        }
                        if (message.StartsWith("REGISTER ", StringComparison.Ordinal))
                        {
                            stream.Write(Encoding.UTF8.GetBytes(Ok(message)));
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or System.Security.Authentication.AuthenticationException
                                           or ObjectDisposedException or InvalidOperationException)
            {
            }
            client.Dispose();
        }

        internal static string Ok(string request)
        {
            var lines = new List<string> { "SIP/2.0 200 OK" };
            foreach (var name in new[] { "Via", "From", "To", "Call-ID", "CSeq" })
            {
                var value = Header(name, request);
                lines.Add(name == "To" ? $"To: {value};tag=registrar" : $"{name}: {value}");
            }
            lines.Add($"Contact: {Header("Contact", request)};expires=3600");
            lines.Add("Content-Length: 0");
            return string.Join("\r\n", lines) + "\r\n\r\n";
        }

        public void Dispose()
        {
            _listener.Stop();
            Drop();
        }
    }

    private static async Task<SipralEventArgs> NextEvent(SipralStack stack, SipralEventKind kind, TimeSpan? within = null)
    {
        using var cancel = new CancellationTokenSource(within ?? Timeout);
        await foreach (var args in stack.Events.WithCancellation(cancel.Token))
        {
            if (args.Kind == kind)
            {
                return args;
            }
        }
        throw new TimeoutException($"no {kind}");
    }

    private static async Task Registered(SipralStack stack)
    {
        while (true)
        {
            var args = await NextEvent(stack, SipralEventKind.RegistrationChanged);
            if (args.Registration?.State == SipralRegistrationState.Registered)
            {
                return;
            }
        }
    }

    private static SipralStack Over(string server, SipralTransport signalling = SipralTransport.Tls,
        string? name = ServerName, SipralTlsTrust? trust = null,
        SipralDomainRules rules = SipralDomainRules.Platform) =>
        new(audio: SipralAudio.Application, signalling: signalling, signallingServer: server,
            tlsServerName: name, tlsTrust: trust, tlsDomainRules: rules);

    /// <summary>RFC 5922 §7.1's own form, a <c>sip:</c> URI the platform's
    /// check never reads, names the domain.</summary>
    [Fact]
    public void ACertificateNamingTheDomainOnlyAsASipUriIsTrusted()
    {
        using var certificate = Certificate(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1),
            names => names.AddUri(new Uri($"sip:{ServerName}")));
        using var registrar = new Registrar(certificate);
        foreach (var rules in new[] { SipralDomainRules.Platform, SipralDomainRules.Rfc5922 })
        {
            using var stack = Over(registrar.Address, trust: SipralTlsTrust.OnlyAuthority(certificate), rules: rules);
            Assert.True(stack.Connected, $"{rules} refused a sip: URI naming the domain");
        }
    }

    /// <summary>A wildcard is the platform's to accept, and RFC 5922 alone
    /// refuses it.</summary>
    [Fact]
    public async Task AWildcardIsTrustedUnlessRfc5922AloneIsAsked()
    {
        using var certificate = Certificate(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1),
            names => names.AddDnsName("*.sipral.test"));
        using var registrar = new Registrar(certificate);
        using (var accepted = Over(registrar.Address, trust: SipralTlsTrust.OnlyAuthority(certificate)))
        {
            Assert.True(accepted.Connected);
        }
        using var strict = Over(registrar.Address, trust: SipralTlsTrust.OnlyAuthority(certificate),
            rules: SipralDomainRules.Rfc5922);
        var failed = await Refused(strict);
        Assert.Equal(SipralTlsFailure.NameMismatch, failed.Tls);
        Assert.Contains("wildcard", failed.Detail);
    }

    [Fact]
    public async Task ARegistrarWhoseAuthorityIsPinnedRegistersTheAccountOverTls()
    {
        using var certificate = Good();
        using var registrar = new Registrar(certificate);
        using var stack = Over(registrar.Address, trust: SipralTlsTrust.OnlyAuthority(certificate));
        Assert.True(stack.Connected);
        var account = stack.AddAccount($"sip:alice@{ServerName}", registrar.Address, registrar: $"sip:{ServerName}");
        account.Register();
        await Registered(stack);
        var (connection, register) = Assert.Single(registrar.Registers());
        Assert.Equal(1, connection);
        Assert.StartsWith("SIP/2.0/TLS ", Header("Via", register));
        Assert.Contains(";transport=tls", Header("Contact", register));
        Assert.Contains(stack.BindAddress, Header("Contact", register));
    }

    /// <summary>A private CA as the only authority works without a
    /// revocation list.</summary>
    [Fact]
    public async Task ACertificateAPinnedAuthoritySignedIsTrustedWithNoRevocationListToAsk()
    {
        using var authorityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var authorityRequest = new CertificateRequest("CN=Sipral test authority", authorityKey, HashAlgorithmName.SHA256);
        authorityRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        authorityRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        // one instant: a leaf may not outlive its issuer
        var now = DateTimeOffset.UtcNow;
        using var authority = authorityRequest.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(1));
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest($"CN={ServerName}", leafKey, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(ServerName);
        leafRequest.CertificateExtensions.Add(names.Build());
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, critical: false));
        using var signed = leafRequest.Create(authority, now.AddMinutes(-5), now.AddDays(1),
            new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });
        using var withKey = signed.CopyWithPrivateKey(leafKey);
        using var leaf = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null);
        using var trusted = X509CertificateLoader.LoadCertificate(authority.Export(X509ContentType.Cert));
        using var registrar = new Registrar(leaf);
        using var stack = Over(registrar.Address, trust: SipralTlsTrust.OnlyAuthority(trusted));
        Assert.True(stack.Connected);
        var account = stack.AddAccount($"sip:alice@{ServerName}", registrar.Address, registrar: $"sip:{ServerName}");
        account.Register();
        await Registered(stack);
    }

    [Fact]
    public async Task ThePinnedCertificateIsTrustedWhateverItsNameAndSigner()
    {
        using var certificate = Good();
        using var registrar = new Registrar(certificate);
        var fingerprint = "SHA256=" + string.Join(":", SHA256.HashData(certificate.RawData).Select(b => b.ToString("X2")));
        using var stack = Over(registrar.Address, name: "a-name-the-certificate-does-not-carry.test",
            trust: SipralTlsTrust.Pinned(fingerprint));
        Assert.True(stack.Connected);
        var account = stack.AddAccount($"sip:alice@{ServerName}", registrar.Address, registrar: $"sip:{ServerName}");
        account.Register();
        await Registered(stack);
    }

    [Fact]
    public async Task AnyOtherCertificateIsRefusedAsUntrusted()
    {
        using var certificate = Good();
        using var registrar = new Registrar(certificate);
        var other = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("another certificate")));
        using var stack = Over(registrar.Address, trust: SipralTlsTrust.Pinned(other));
        var failed = await Refused(stack);
        Assert.Equal(SipralTlsFailure.Untrusted, failed.Tls);
        Assert.Contains("pinned", failed.Detail);
    }

    /// <summary>Every line of <c>bindings/fixtures/pin-forms.txt</c>, the
    /// list each layer's parser is held to.</summary>
    [Fact]
    public void EveryFormAnAdministratorCopiesIsRead()
    {
        var listed = Path.Combine(Path.GetDirectoryName(Here())!, "..", "..", "fixtures", "pin-forms.txt");
        var digest = Array.Empty<byte>();
        var checkedForms = 0;
        foreach (var line in File.ReadAllText(listed, Encoding.UTF8).Split('\n'))
        {
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }
            var tab = line.IndexOf('\t');
            var verdict = tab < 0 ? line : line[..tab];
            var text = tab < 0 ? "" : line[(tab + 1)..];
            switch (verdict)
            {
                case "digest":
                    digest = Convert.FromHexString(text);
                    break;
                case "accept":
                    Assert.True(digest.SequenceEqual(SipralTlsTrust.PinDigest(text)), text);
                    checkedForms++;
                    break;
                default:
                    Assert.Throws<ArgumentException>(() => SipralTlsTrust.PinDigest(text));
                    checkedForms++;
                    break;
            }
        }
        Assert.Equal(32, digest.Length);
        Assert.True(checkedForms > 20, $"only {checkedForms} forms were read");
    }

    private static string Here([System.Runtime.CompilerServices.CallerFilePath] string here = "") => here;

    private static async Task<SipralTransportFailedEventInfo> Refused(SipralStack stack)
    {
        var args = await NextEvent(stack, SipralEventKind.TransportFailed);
        Assert.False(stack.Connected);
        var failed = Assert.IsType<SipralTransportFailedEventInfo>(args.TransportFailed);
        Assert.Equal(SipralTransport.Tls, failed.Protocol);
        return failed;
    }

    [Fact]
    public async Task ACertificateNoTrustedAuthoritySignedIsUntrusted()
    {
        using var certificate = Good();
        using var registrar = new Registrar(certificate);
        using var stack = Over(registrar.Address);
        var failed = await Refused(stack);
        Assert.Equal(SipralTlsFailure.Untrusted, failed.Tls);
        Assert.False(string.IsNullOrEmpty(failed.Detail));
        var account = stack.AddAccount($"sip:alice@{ServerName}", registrar.Address, registrar: $"sip:{ServerName}");
        account.Register();
        Assert.True(account.WantsRegistration);
        Assert.Empty(registrar.Registers());
    }

    [Fact]
    public async Task ACertificateForAnotherNameIsANameMismatch()
    {
        using var certificate = Good();
        using var registrar = new Registrar(certificate);
        using var stack = Over(registrar.Address, name: "other.sipral.test",
            trust: SipralTlsTrust.OnlyAuthority(certificate));
        Assert.Equal(SipralTlsFailure.NameMismatch, (await Refused(stack)).Tls);
    }

    /// <summary>With a private CA beside the platform's, a wrong name is
    /// still reported as a name mismatch, not hidden by the chain
    /// error.</summary>
    [Fact]
    public async Task APrivateAuthorityBesideThePlatformsTrustsItsOwnAndStillChecksTheName()
    {
        using var certificate = Good();
        using (var registrar = new Registrar(certificate))
        using (var stack = Over(registrar.Address, trust: SipralTlsTrust.PrivateAuthority(certificate)))
        {
            Assert.True(stack.Connected);
            var account = stack.AddAccount($"sip:alice@{ServerName}", registrar.Address, registrar: $"sip:{ServerName}");
            account.Register();
            await Registered(stack);
        }
        using (var registrar = new Registrar(certificate))
        using (var stack = Over(registrar.Address, name: "other.sipral.test",
            trust: SipralTlsTrust.PrivateAuthority(certificate)))
        {
            Assert.Equal(SipralTlsFailure.NameMismatch, (await Refused(stack)).Tls);
        }
    }

    /// <summary>A root, an intermediate it signs (that may name
    /// <c>corp.test</c> and the names under it alone, when
    /// <paramref name="constrained"/>), and the registrar's certificate the
    /// intermediate signs, its subjectAltName what <paramref name="named"/>
    /// puts there: the registrar's certificate with its key, the
    /// intermediate it sends beside it, and the root to trust.</summary>
    private static (X509Certificate2 Leaf, X509Certificate2Collection Intermediates, X509Certificate2 Root) Chain(
        bool constrained, Action<SubjectAlternativeNameBuilder> named)
    {
        var now = DateTimeOffset.UtcNow;
        CertificateRequest Authority(string name, ECDsa key)
        {
            var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            return request;
        }
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = Authority("Sipral test root", rootKey).CreateSelfSigned(now.AddMinutes(-5), now.AddDays(1));
        using var middleKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var middleRequest = Authority("Sipral test intermediate", middleKey);
        if (constrained)
        {
            // nameConstraints (RFC 5280 §4.2.1.10): permittedSubtrees, one dNSName, corp.test
            middleRequest.CertificateExtensions.Add(new X509Extension(
                "2.5.29.30", Convert.FromHexString("300fa00d300b8209636f72702e74657374"), critical: true));
        }
        using var middleSigned = middleRequest.Create(root, now.AddMinutes(-5), now.AddDays(1),
            new byte[] { 2, 4, 6, 8, 1, 3, 5, 7 });
        using var middle = middleSigned.CopyWithPrivateKey(middleKey);
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest(
            constrained ? "CN=pbx.corp.test" : $"CN={ServerName}", leafKey, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        named(names);
        leafRequest.CertificateExtensions.Add(names.Build());
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, critical: false));
        using var signed = leafRequest.Create(middle, now.AddMinutes(-4), now.AddHours(23),
            new byte[] { 7, 5, 3, 1, 8, 6, 4, 2 });
        using var withKey = signed.CopyWithPrivateKey(leafKey);
        return (
            X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null),
            new X509Certificate2Collection(X509CertificateLoader.LoadCertificate(middle.Export(X509ContentType.Cert))),
            X509CertificateLoader.LoadCertificate(root.Export(X509ContentType.Cert)));
    }

    /// <summary>A private CA whose registrar certificate an intermediate
    /// signed, the intermediate sent in the handshake: trusted beside the
    /// platform's anchors as when it is the only one.</summary>
    [Fact]
    public async Task APrivateAuthorityWithAnIntermediateIsTrustedBesideThePlatformsAsAlone()
    {
        var (leaf, intermediates, root) = Chain(constrained: false, names => names.AddDnsName(ServerName));
        using (leaf)
        using (root)
        {
            foreach (var (trust, which) in new[]
                {
                    (SipralTlsTrust.PrivateAuthority(root), "beside the platform's"),
                    (SipralTlsTrust.OnlyAuthority(root), "alone"),
                })
            {
                using var registrar = new Registrar(leaf, intermediates: intermediates);
                using var stack = Over(registrar.Address, trust: trust);
                Assert.True(stack.Connected, $"the root {which} refused the chain the registrar sent");
                var account = stack.AddAccount($"sip:alice@{ServerName}", registrar.Address, registrar: $"sip:{ServerName}");
                account.Register();
                await Registered(stack);
            }
        }
    }

    /// <summary>A <c>sip:</c> URI is held to the name constraints of the
    /// intermediate above it, which the platform checks a dNSName against
    /// and skips for a URI: one constrained to <c>corp.test</c> vouches for
    /// <c>sip:pbx.corp.test</c> and never for <c>sip:registrar.sipral.test</c>,
    /// under either trust that names the root.</summary>
    [Fact]
    public async Task ASipUriTheIntermediateMayNotNameIsRefused()
    {
        var (outside, outsideMiddle, outsideRoot) =
            Chain(constrained: true, names => names.AddUri(new Uri($"sip:{ServerName}")));
        var (inside, insideMiddle, insideRoot) =
            Chain(constrained: true, names => names.AddUri(new Uri("sip:pbx.corp.test")));
        using (outside)
        using (outsideRoot)
        using (inside)
        using (insideRoot)
        {
            foreach (var only in new[] { true, false })
            {
                foreach (var rules in new[] { SipralDomainRules.Platform, SipralDomainRules.Rfc5922 })
                {
                    using (var registrar = new Registrar(outside, intermediates: outsideMiddle))
                    using (var stack = Over(registrar.Address, rules: rules, trust: only
                        ? SipralTlsTrust.OnlyAuthority(outsideRoot) : SipralTlsTrust.PrivateAuthority(outsideRoot)))
                    {
                        var failed = await Refused(stack);
                        Assert.True(SipralTlsFailure.NameMismatch == failed.Tls, $"{rules}, only {only}: {failed.Detail}");
                    }
                    using (var registrar = new Registrar(inside, intermediates: insideMiddle))
                    using (var stack = Over(registrar.Address, name: "pbx.corp.test", rules: rules, trust: only
                        ? SipralTlsTrust.OnlyAuthority(insideRoot) : SipralTlsTrust.PrivateAuthority(insideRoot)))
                    {
                        Assert.True(stack.Connected, $"{rules}, only {only}: a sip: URI inside the constraint was refused");
                    }
                }
            }
        }
    }

    /// <summary>A certificate the private CA issued for client
    /// authentication only (a phone's, from the PBX's own CA) is no server
    /// certificate, under either trust that names the CA.</summary>
    [Fact]
    public async Task ACertificateAPrivateAuthorityIssuedForClientsOnlyIsRefusedAsAServers()
    {
        using var authorityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var authorityRequest = new CertificateRequest("CN=Sipral test authority", authorityKey, HashAlgorithmName.SHA256);
        authorityRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        authorityRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        var now = DateTimeOffset.UtcNow;
        using var authority = authorityRequest.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(1));
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest($"CN={ServerName}", leafKey, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(ServerName);
        leafRequest.CertificateExtensions.Add(names.Build());
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, critical: false));
        using var signed = leafRequest.Create(authority, now.AddMinutes(-5), now.AddDays(1),
            new byte[] { 8, 7, 6, 5, 4, 3, 2, 1 });
        using var withKey = signed.CopyWithPrivateKey(leafKey);
        using var leaf = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null);
        using var trusted = X509CertificateLoader.LoadCertificate(authority.Export(X509ContentType.Cert));
        foreach (var trust in new[] { SipralTlsTrust.PrivateAuthority(trusted), SipralTlsTrust.OnlyAuthority(trusted) })
        {
            using var registrar = new Registrar(leaf);
            using var stack = Over(registrar.Address, trust: trust);
            var failed = await Refused(stack);
            Assert.Equal(SipralTlsFailure.Untrusted, failed.Tls);
            Assert.Empty(registrar.Registers());
        }
    }

    [Fact]
    public async Task AnExpiredCertificateIsExpired()
    {
        using var certificate = Certificate(new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero),
            new DateTimeOffset(2020, 1, 2, 0, 0, 0, TimeSpan.Zero));
        using var registrar = new Registrar(certificate);
        using var stack = Over(registrar.Address, trust: SipralTlsTrust.OnlyAuthority(certificate));
        Assert.Equal(SipralTlsFailure.Expired, (await Refused(stack)).Tls);
    }

    [Fact]
    public async Task AServerThatDoesNotSpeakTlsRefusesTheHandshake()
    {
        using var registrar = new Registrar(plainToTls: true);
        using var stack = Over(registrar.Address);
        Assert.Equal(SipralTlsFailure.HandshakeRefused, (await Refused(stack)).Tls);
    }

    [Fact]
    public async Task NobodyListeningIsARefusedConnectionAndNoTlsReason()
    {
        var nobody = new TcpListener(IPAddress.Loopback, 0);
        nobody.Start();
        var address = $"127.0.0.1:{((IPEndPoint)nobody.LocalEndpoint).Port}";
        nobody.Stop();
        using var stack = Over(address);
        var failed = await Refused(stack);
        Assert.Equal(SipralTransportError.ConnectionRefused, failed.Error);
        Assert.Equal(SipralTlsFailure.None, failed.Tls);
    }

    [Fact]
    public async Task TheAccountRegistersAgainOnTheNewConnection()
    {
        using var registrar = new Registrar();
        using var stack = Over(registrar.Address, SipralTransport.Tcp, name: null);
        var account = stack.AddAccount("sip:alice@sipral.invalid", registrar.Address, registrar: "sip:sipral.invalid");
        account.Register();
        await Registered(stack);
        var first = stack.BindAddress;

        registrar.Drop();
        var lost = await NextEvent(stack, SipralEventKind.TransportFailed);
        Assert.Equal(SipralTransportError.Closed, lost.TransportFailed!.Error);
        Assert.Equal(SipralTransport.Tcp, lost.TransportFailed.Protocol);
        var deadline = DateTime.UtcNow + Timeout;
        while (!registrar.Registers().Any(r => r.Connection == 2) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(50);
        }
        var again = registrar.Registers().Where(r => r.Connection == 2).Select(r => r.Message).FirstOrDefault();
        Assert.NotNull(again);
        Assert.NotEqual(first, stack.BindAddress);
        Assert.Contains(stack.BindAddress, Header("Contact", again!));
        Assert.Contains(";transport=tcp", Header("Contact", again!));
    }

    /// <summary>The stack retires the main connection when keep-alives stop
    /// being answered (RFC 5626 §4.4.1).</summary>
    [Fact]
    public async Task AConnectionTheStackLetGoOfIsMadeAgain()
    {
        using var registrar = new Registrar();
        using var stack = Over(registrar.Address, SipralTransport.Tcp, name: null);
        var account = stack.AddAccount("sip:alice@sipral.invalid", registrar.Address, registrar: "sip:sipral.invalid");
        account.Register();
        await Registered(stack);
        var first = stack.BindAddress;

        SipralErrors.Call(
            () => NativeMethods.sipral_stack_transport_failed(
                stack.Handle, global::Sipral.Sipral.TransportMain, (uint)SipralTransportError.TimedOut, stack.NowMs),
            "sipral_stack_transport_failed");
        var lost = await NextEvent(stack, SipralEventKind.TransportFailed);
        Assert.Equal(global::Sipral.Sipral.TransportMain, lost.TransportFailed!.Transport);
        var deadline = DateTime.UtcNow + Timeout;
        while (!registrar.Registers().Any(r => r.Connection == 2) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(50);
        }
        var again = registrar.Registers().Where(r => r.Connection == 2).Select(r => r.Message).FirstOrDefault();
        Assert.NotNull(again);
        Assert.NotEqual(first, stack.BindAddress);
        Assert.Contains(stack.BindAddress, Header("Contact", again!));
    }

    /// <summary>Twenty simultaneous INVITEs: how many got 480, counting
    /// retransmissions once.</summary>
    private static async Task<int> Rush(SipralInviteLimit? limit)
    {
        using var stack = new SipralStack(audio: SipralAudio.Application, inviteLimit: limit);
        stack.AddAccount("sip:bob@sipral.invalid", "127.0.0.1:9");
        using var caller = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var here = $"127.0.0.1:{((IPEndPoint)caller.Client.LocalEndPoint!).Port}";
        var (host, port) = SipralStack.ParseAddress(stack.BindAddress);
        for (var n = 0; n < 20; n++)
        {
            var invite =
                $"INVITE sip:bob@{stack.BindAddress} SIP/2.0\r\n" +
                $"Via: SIP/2.0/UDP {here};branch=z9hG4bK-rush-{n}\r\n" +
                "Max-Forwards: 70\r\n" +
                $"From: <sip:trunk@{here}>;tag=rush{n}\r\n" +
                $"To: <sip:bob@{stack.BindAddress}>\r\n" +
                $"Call-ID: rush-{n}@trunk\r\n" +
                "CSeq: 1 INVITE\r\n" +
                $"Contact: <sip:trunk@{here}>\r\n" +
                "Content-Length: 0\r\n\r\n";
            var bytes = Encoding.UTF8.GetBytes(invite);
            caller.Send(bytes, bytes.Length, new IPEndPoint(IPAddress.Parse(host), port));
        }
        var refused = new HashSet<string>();
        var until = DateTime.UtcNow + TimeSpan.FromSeconds(2);
        while (DateTime.UtcNow < until)
        {
            using var wait = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
            try
            {
                var got = await caller.ReceiveAsync(wait.Token);
                var text = Encoding.UTF8.GetString(got.Buffer);
                if (text.StartsWith("SIP/2.0 480 ", StringComparison.Ordinal))
                {
                    refused.Add(Header("Call-ID", text) ?? string.Empty);
                }
            }
            catch (OperationCanceledException)
            {
            }
        }
        return refused.Count;
    }

    [Fact]
    public async Task TheDefaultAnswersARush480AndTheVoiceAgentPresetTakesIt()
    {
        Assert.Equal(10, await Rush(null));
        Assert.Equal(0, await Rush(SipralInviteLimit.VoiceAgent));
        Assert.Equal(new SipralInviteLimit(10, 2000), SipralInviteLimit.Default);
        Assert.Equal(128u, SipralInviteLimit.VoiceAgent.Burst);
    }
}
