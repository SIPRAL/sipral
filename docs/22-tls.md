<!--
SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
Copyright (c) 2026 Sipral
-->

# 22 — TLS, per platform

Sipral signals and relays over TLS with the platform's own trust, a private
authority, or one pinned certificate, and the check is always on. This document
says what is checked, by whom, against which trust anchors, and how to set each
of the three on Linux, Windows, macOS and iOS, and Android, with working
samples in C, Python, C#, Swift and Kotlin.

What you get:

- **A PBX with a self-signed certificate is one setting**: its SHA-256
  fingerprint ("A PBX's own certificate, pinned").
- **SIP's own certificate rules, RFC 5922, in every layer that can apply
  them**, on top of the platform's check, `sip:` identities and name
  constraints included ("What the platform checks, and what RFC 5922 adds").
- **Mutual TLS with the key where the platform keeps it**: the Secure Enclave
  or the Keychain, Android Keystore, the Windows key store ("A client
  certificate").
- **A failed handshake says why.** Untrusted, wrong name, expired, client
  certificate required, refused or expired: each is a code and the TLS
  library's own sentence ("What the application sees when TLS fails").
- **Post-quantum key exchange**, X25519MLKEM768, in the optional networking
  component built with AWS-LC (`26-network.md`).

The samples were built and run, and the outputs quoted are what the runs
printed, against the lab's TLS endpoint described under "The lab's TLS
endpoint".

## Who checks what

The application chooses the TLS (`01-architecture.md`, "Who owns the sockets,
the resolver and TLS"; `20-security-model.md`, "A small attack surface by
design"), and the stack links no TLS library of its own.
So the certificate check is done by whoever drives the connection: the
platform's TLS library, through the application or a binding, or rustls in
the optional networking component (`26-network.md`), for a program that has
no TLS of its own:

| Connection | Opened by | Certificate checked by | Checked against | Where |
|---|---|---|---|---|
| SIP over TLS, C | the application, through the C ABI: `transport` `SIPRAL_TRANSPORT_TLS`, `sipral_stack_transport_bind`, bytes in with `sipral_stack_receive_stream`, out with `sipral_stack_poll_transmit` | the application's TLS library, and the application's own RFC 5922 check | the SIP domain the user configured | `crates/sipral-ffi/src/transport.rs`; the stack only frames the bytes (`crates/sipral-core/src/msg/framer.rs`) |
| SIP over TLS, C, with no TLS of the application's | the networking component, `sipral_network_start`: a connection per `SIPRAL_EVENT_KIND_TRANSPORT_WANTED` | rustls, against the platform's trust store, a private authority or a pin (`sipral_network_config_t::trust`), or the account's `tls_pin_sha256` | `tls_server_name`, or the host of the account's `server_uri` (RFC 5922 §7.3), by the HTTPS rules | `crates/sipral-net`, `crates/sipral-ffi/src/network/driver.rs`; `26-network.md` |
| SIP over TLS, Python | the binding, `Stack(signalling=Transport.TLS)` | Python's `ssl` (OpenSSL) | `tls_server_name`, or the host part of `signalling_server` | `bindings/python/sipral/signalling.py`, `bindings/python/sipral/stack.py` |
| SIP over TLS, .NET | the binding, `new SipralStack(signalling: SipralTransport.Tls)` | `SslStream` | `tlsServerName`, or the host part of `signallingServer` | `bindings/dotnet/Sipral/SipralSignalling.cs` |
| SIP over TLS, Kotlin | the binding, `SipralClient.open(signalling = SipralTransport.TLS)` | `SSLSocket`'s trust managers; the name by the HTTPS rules, in the binding | `tlsServerName`, or the host part of `signallingServer` | `bindings/kotlin/.../idiomatic/SipralSignalling.kt` |
| SIP over TLS, Swift | the binding, on Apple platforms only, `SipralStack(signalling: .tls)` | Network.framework and `SecTrust` with the SSL policy | `tlsServerName`, or the host part of `signallingServer` | `bindings/swift/Sources/Sipral/Signalling.swift` |
| SIP over TLS, Swift, an account's own connection | the binding, `addAccount(streamProtocol: .tls)`, on `SIPRAL_EVENT_KIND_TRANSPORT_WANTED` | as above, or the account's `tlsPin` | `tlsServerName`, or the host of the account's `serverUri` (RFC 5922 §7.3), or the address connected to | `bindings/swift/Sources/Sipral/SipralStack.swift`, `openStreamLink` |
| TURN over TLS, Python | the binding, on `SIPRAL_EVENT_KIND_TURN_STREAM` | Python's `ssl` (OpenSSL) | `turn_server_name`, or the host part of `turn_server` | `bindings/python/sipral/stack.py`, `_open_turn_stream` |
| TURN over TLS, .NET | the binding | `SslStream` | `turnServerName`, or the host part of `turnServer` | `bindings/dotnet/Sipral/SipralStack.cs`, `OpenTurnStream` |
| TURN over TLS, Kotlin | the binding | `SSLSocket`, endpoint identification `HTTPS` | `SipralTurnServer.serverName`, or the host part of `address` | `bindings/kotlin/sipral/src/main/kotlin/org/sipral/idiomatic/SipralClient.kt`, `openTurnStream` |
| TURN over TLS, Swift | the binding, on Apple platforms only | Network.framework and `SecTrust` | `TurnServer.serverName`, or the host part of `address` | `bindings/swift/Sources/Sipral/TurnConnection.swift` |
| TURN over TLS, C | the application | the application's TLS library | the name the application chose | `crates/sipral-ffi/src/nat.rs`, `sipral_stack_turn_connected` |

Three things follow from the table:

- **Each idiomatic layer signals over UDP, TCP or TLS.** Over the last two
  a stack keeps one connection to the server it was given, carries every
  account and call on it, reads the server's own requests off it, and
  connects again when it is lost (see "SIP over TLS in the four layers"
  below). The name those layers check is read as the next section says: the
  HTTPS rules with a `sip:` URI accepted besides, or RFC 5922 alone when
  asked.
- **Nothing in any binding turns checking off.** None of them takes a
  "verify: false"; a certificate that fails is a relay that is not made.
  With roots handed over, those roots replace the platform's rather than
  joining them (`20-security-model.md`, "A TURN server reached over TLS is
  checked by the application's TLS").
- **A `sips:` request goes over TLS or not at all.** RFC 3261 §26.2.2 has
  every hop of a SIPS request secured with TLS, so the endpoint refuses,
  before anything is drawn or written, a request outside a dialog whose
  Request-URI, first `Route` or `Contact` is `sips:`, or a REGISTER whose
  address of record is, when the transport it was given is not TLS or
  secure WebSocket: `SendError::SipsNeedsTls`, which a call or a
  registration reports as `UaError::Send` and the C ABI as
  `SIPRAL_STATUS_NOT_SENT` with the reason in the last error. A
  subscription that cannot be sent for it ends as unreachable. A dialog
  keeps the flow it was made on, so one that a SIPS request opened stays
  on TLS. A request that *arrives* with a `sips:` Request-URI over another
  transport is answered as any other, so bind a line that must only be
  reached securely to a TLS transport alone.

## What the platform checks, and what RFC 5922 adds

Every platform library above checks the chain up to a trusted anchor, the
validity dates, and the host name by the rules HTTPS uses: a `dNSName` in
`subjectAltName` equal to the name, a wildcard allowed in its leftmost
label, an IP-address entry when the name is an address. Apple's TLS also
wants `serverAuth` among the certificate's extended key usages
(`scripts/lab.sh`, `turn_certificate`, which adds it for that reason).

For a TURN server that is the right check, and it is the one the bindings
apply. For a SIP server Sipral adds RFC 5922, which says how a SIP
domain's certificate is read.

- **Which identities count** (§7.1). A `sip:` URI in `subjectAltName` with
  no user part names a SIP domain. A `dNSName` counts only when there is no
  such URI. The subject's CN may count when there is no `subjectAltName` at
  all; Sipral never reads it, because a name constraint on an intermediate
  does not reach it.
- **How they compare** (§7.2). As whole DNS names, case-insensitively. No
  suffix matching, and **no wildcard**: `*.example.com` matches only the
  literal `*.example.com`.
- **Against what** (§7.3). The domain of the SIP URI the user configured —
  `example.com` in `sips:alice@example.com` — not the host an SRV lookup
  turned it into. A client that finds no match closes the connection at
  once.

So a platform check alone accepts `*.lab.sipral.test` for
`turn.lab.sipral.test`, and never looks at a `sip:` URI.

**What Sipral does with it.** Once the platform has verified the chain,
every connection to a SIP server has its name read by one rule, in the core
(`sipral_core::domain_certificate`; `sipral_certificate_check_domain_in_chain`
in the C ABI, ABI 1.11, and `sipral_certificate_check_domain` for the leaf
alone, ABI 1.8), under one of two settings:

| `domain_rules` | A `sip:` URI naming the domain | A `dNSName` that is the domain | A wildcard covering it | A `dNSName` beside a `sip:` URI for another domain |
|---|---|---|---|---|
| `SIPRAL_DOMAIN_RULES_PLATFORM` (0, the default) | accepted | accepted | accepted, as the platform accepts it | accepted, as the platform accepts it |
| `SIPRAL_DOMAIN_RULES_RFC5922` (1) | accepted | accepted | refused | refused |

The default accepts what the platform accepts, wildcards included
— a hosted PBX on a provider's subdomain often has one — and adds RFC 5922's
own form, the `sip:` URI, which no platform reads. `RFC5922` is for the
deployment that wants RFC 5922 and nothing else; a refusal under it is a
name mismatch, `SIPRAL_TLS_FAILURE_NAME_MISMATCH`, its detail saying which
reading refused it. The C entry point takes the leaf's DER, the DER of the
authorities above it one after another, the domain, the rules and whether
the platform's own check accepted the name, so an application's verifier
needs nothing else: `SIPRAL_STATUS_OK` accepts,
`SIPRAL_STATUS_CERTIFICATE_REFUSED` refuses. The C sample below
writes the check out in full, for an application that wants to see or adapt
it; the same check in C# and in Kotlin is further down, and all three refused
the wildcard certificate and took the `sip:` URI one when they were run.

A platform holds a `dNSName` or an address to the name constraints of the
authorities above the certificate and skips a URI, so a `sip:` URI counts
only where every one of those constraints allows its host, read as the
`dNSName` or address it stands for: an intermediate constrained to
`corp.example` vouches for `sip:pbx.corp.example`, never for
`sip:example.com`. The anchor's constraints count as an intermediate's: a
root constrained to `corp.example` that signs the server's certificate
itself vouches for no other domain either. The networking component reads
the constraints in the chain the server sent and in every trusted root that
could have signed one of its certificates, and on iOS in the chain the
Security framework built. A layer that runs its own TLS hands
`sipral_certificate_check_domain_in_chain` the chain its platform gives, the
anchor included: Swift the chain `SecTrust` built; Kotlin and the JVM jar the
`X509Certificate[]` the server sent and every accepted issuer of its trust
managers that could have signed one of them; .NET the elements of the
`X509Chain` built; Python the chain OpenSSL verified, which
`SSLSocket.get_verified_chain` returns from 3.13 on and the object the
`ssl` module wraps from 3.10 (on 3.9 the server's certificate has to name it
by a DNS name or address); Node.js the issuer
certificates of the peer certificate and every trusted authority that could
have signed one of them, since Node links that chain from what the server
sent and a server can send a certificate under a trusted root's name. Each
layer's tests serve a certificate naming the domain only by a `sip:` URI
under an intermediate constrained to `corp.test`, and the connection is
refused as a name mismatch, while a URI inside `corp.test` is taken; the
networking component, Kotlin and Node.js also serve one signed by a root so
constrained, which the server never sends, and the networking component and
Node.js one sent beside a look-alike of that root.
`sipral_certificate_check_domain` takes the leaf alone, for a caller
that has no chain. An address is named by a `sip:` URI alone, never by a
`dNSName` that spells it, as the HTTPS rules read it.

Each layer takes the setting where it takes its trust, and applies it to its
own signalling connection and to every account's own connection:

| Layer | Setting | Notes |
|---|---|---|
| C, networking component | `sipral_network_config_t::domain_rules` | rustls's verifier refuses the name only after the chain, the dates and revocation held, which is when a `sip:` URI is still read |
| Swift | `SipralStack(tlsDomainRules:)` | `SecTrust` evaluated again without a name when it refused the name alone |
| Kotlin | `SipralClient.open(tlsDomainRules = ...)` | the binding's own HTTPS name check, then the core's |
| .NET | `new SipralStack(tlsDomainRules: ...)` | `SslPolicyErrors.RemoteCertificateNameMismatch` alone, after the chain held |
| Python | `Stack(tls_domain_rules=...)` | contexts `TlsTrust` builds verify the chain in the handshake and leave the name to the binding; a context the application gave (`TlsTrust.from_context`) checks the name itself, and the rule can only refuse more after it |
| Node.js | `Stack.open({ tlsDomainRules })` | in `checkServerIdentity`, after Node's own check |
| React Native | the default | the Swift and Kotlin layers beneath, with the platform's trust or a pin (`tlsPin`) |
| Dart | the platform's reading | `dart:io` checks the name itself, before the layer sees the certificate: give the server a certificate with a `dNSName`, or the account a `tlsPin` |

An account's own connection is held to `tls_server_name` when one was given,
else to the domain of the account's `server_uri` (§7.3), else to the address
connected to, in every layer.

## A PBX's own certificate, pinned

A PBX on a LAN usually serves a certificate it signed itself, for
`localhost` or its factory hostname, and no authority an application ships
vouches for it. With Sipral an account pins that one
certificate by the SHA-256 fingerprint of its DER encoding
(`Account::tls_pin`, `sipral::CertificatePin`): 64 hexadecimal digits in
either case, colons and spaces among them ignored, bare or after one of the
prefixes the tools print, matched in any case — `sha256 Fingerprint=` and
`SHA256 Fingerprint=` (the whole line `openssl x509 -noout -fingerprint
-sha256` prints, OpenSSL 3 and 1.1), `sha-256 ` (RFC 8122, as `a=fingerprint`
writes it) and `SHA256=`. Anything else is refused, another hash named in
front as such; every layer reads a pin by the same rule. The application's certificate verifier hands the leaf
certificate the server presented to `CertificatePin::check`, which compares
the digests in constant time; `crates/sipral/examples/tls.rs` does it as a
`rustls` verifier (`--pin`). Over the C ABI the pin is
`sipral_account_config_t::tls_pin_sha256` and the check
`sipral_account_check_certificate`, which answers
`SIPRAL_STATUS_CERTIFICATE_REFUSED` for another certificate.

With a pin, the fingerprint is the whole verdict:

- **Chain and trust anchors** are not consulted. The pin replaces them.
- **The host name is not checked.** The pin names every byte of one
  certificate, its public key included, which a matching name cannot add
  to, and the name in a PBX's own certificate is the part most often wrong.
  Connections without a pin keep RFC 5922's rules above.
- **An expired certificate that matches is accepted**, and
  `PinnedCertificate::expired` says so for the application to warn. Its
  dates were written by the holder of the pinned key, so they protect
  against nobody else, and a PBX whose year-long self-signed certificate
  lapsed would otherwise go silent mid-deployment. To stop trusting it, pin
  the new certificate.
- **The handshake signature is still verified**: a matching certificate
  proves nothing until the server has shown it holds the key.

## The lab's TLS endpoint

The lab has two kinds of TLS listener. Asterisk's, for SIP, are described
under "SIP over TLS in the four layers" below (`scripts/lab.sh tls`). The
other is coturn's, on 5349, in `scripts/lab.sh turn`
(`interop/turn/compose.override.yaml`). Its certificate is made for each run
by `turn_certificate` in `scripts/lab.sh`: self-signed, P-256, for
`turn.lab.sipral.test` as both CN and `subjectAltName`, with `serverAuth`.
Self-signed means the certificate is its own authority, so trusting "the
lab's CA" and pinning it are the same act: hand the file over as the only
root.

The step runs the TURN-over-TLS call through the Python, .NET and Kotlin
layers with that certificate as the only root (`SIPRAL_TURN_CA`) and the
name as `SIPRAL_TURN_NAME`. To get the same endpoint without the rest of the
lab — which is how the samples here were run, on the lab VM — make the
certificate the way the step does and start coturn with the step's own
flags:

```text
$ mkdir -p certs && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -days 1 -subj "/CN=turn.lab.sipral.test" \
    -addext "subjectAltName=DNS:turn.lab.sipral.test" -addext extendedKeyUsage=serverAuth \
    -keyout certs/turn.key -out certs/turn.pem
$ chmod 755 certs && chmod 644 certs/turn.key certs/turn.pem
$ TURN_PASSWORD=$(openssl rand -hex 12)
$ docker run -d --name turn-tls --network host -v "$PWD/certs:/certs:ro" \
    coturn/coturn:4.18.0-debian -n --listening-port=3478 --tls-listening-port=5349 \
    --cert=/certs/turn.pem --pkey=/certs/turn.key --lt-cred-mech \
    --realm=lab.sipral.test --user="sipral:$TURN_PASSWORD" \
    --min-port=49152 --max-port=49251 --log-file=stdout --simple-log
```

In the commands below `LAB` is that host's address, reachable from the
machine running the sample, and `turn.pem` is the certificate copied from
it. The runs quoted used this container on the lab VM, on ports of its own
beside the lab's, and a TURN user and password drawn for the run. The samples take the name to check as an argument, since the lab
certificate names `turn.lab.sipral.test` and the server is reached by
address. Give the name whenever you connect by address: without one, the host
part is checked against the certificate as an IP address.

## Linux

**Trust anchors by default.** OpenSSL's default verify locations, which a
distribution points at its own bundle (`/etc/ssl/certs` on Debian and
Ubuntu, `/etc/pki/tls/certs` on Fedora), overridable per process with
`SSL_CERT_FILE` and `SSL_CERT_DIR`. Python's `ssl.create_default_context()`
reads the same.

**Adding a private CA** for every program on the machine: copy it, in PEM
with a `.crt` name, to `/usr/local/share/ca-certificates/` and run
`update-ca-certificates` (Debian, Ubuntu), or to
`/etc/pki/ca-trust/source/anchors/` and run `update-ca-trust` (Fedora,
RHEL). For one program only, load it beside the defaults:
`SSL_CTX_set_default_verify_paths` and then `SSL_CTX_load_verify_locations`
in C; `context = ssl.create_default_context()` and then
`context.load_verify_locations(cafile=...)` in Python.

**Pinning one authority:** load that file and nothing else —
`SSL_CTX_load_verify_locations` without the default paths, or
`ssl.create_default_context(cafile=...)`, which loads only the file when one
is given.

### SIP over TLS, in C with OpenSSL

A complete client: it connects, lets OpenSSL verify the chain, applies RFC
5922 to the certificate, and only then creates a stack speaking
`SIPRAL_TRANSPORT_TLS` over the connection and registers through it. The
same file builds on macOS against Homebrew's OpenSSL, with
`-I/opt/homebrew/opt/openssl@3/include -L/opt/homebrew/opt/openssl@3/lib`
added, which is where the runs below were made; on Debian it compiles with
the flags below.

```c
/* SIP over TLS through the C ABI, with OpenSSL doing the TLS and the
 * application doing RFC 5922's identity check.
 *
 *   sip_tls <address> <port> <sip-domain> [ca-file]
 *
 * With ca-file, that file's authorities are the only ones trusted;
 * without it, the platform's store as OpenSSL finds it. */
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "sipral.h"

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int entropy(uint8_t *out, size_t len)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    ssize_t got = read(fd, out, len);
    close(fd);
    return got == (ssize_t)len;
}

/* RFC 5922 section 7.2: the whole name, case-insensitively, and nothing
 * that looks like a wildcard or a suffix. */
static int same_domain(const char *name, size_t name_len, const char *domain)
{
    return name_len == strlen(domain) && strncasecmp(name, domain, name_len) == 0;
}

/* RFC 5922 section 7.1: a "sip:" URI with no user part in subjectAltName
 * names a SIP domain; a dNSName counts only when there is no such URI; the
 * subject's CN only when there is no subjectAltName at all. */
static int rfc5922_identity(X509 *certificate, const char *domain, const char **why)
{
    GENERAL_NAMES *names = X509_get_ext_d2i(certificate, NID_subject_alt_name, NULL, NULL);
    if (names == NULL) {
        char cn[256];
        int len = X509_NAME_get_text_by_NID(X509_get_subject_name(certificate), NID_commonName,
                                            cn, sizeof cn);
        *why = "no subjectAltName, and the subject's CN is not the domain";
        return len > 0 && same_domain(cn, (size_t)len, domain);
    }
    int uri_found = 0;
    int uri_matched = 0;
    int dns_matched = 0;
    for (int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
        const GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
        if (name->type == GEN_URI) {
            const char *uri = (const char *)ASN1_STRING_get0_data(name->d.uniformResourceIdentifier);
            size_t len = (size_t)ASN1_STRING_length(name->d.uniformResourceIdentifier);
            if (len > 4 && strncasecmp(uri, "sip:", 4) == 0 && memchr(uri, '@', len) == NULL) {
                uri_found = 1;
                uri_matched |= same_domain(uri + 4, len - 4, domain);
            }
        } else if (name->type == GEN_DNS) {
            const char *dns = (const char *)ASN1_STRING_get0_data(name->d.dNSName);
            size_t len = (size_t)ASN1_STRING_length(name->d.dNSName);
            dns_matched |= same_domain(dns, len, domain);
        }
    }
    GENERAL_NAMES_free(names);
    if (uri_found) {
        *why = "no sip: URI in subjectAltName names the domain";
        return uri_matched;
    }
    *why = "no dNSName in subjectAltName names the domain, and wildcards do not count";
    return dns_matched;
}

static int connect_to(const char *address, int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in at = { 0 };
    at.sin_family = AF_INET;
    at.sin_port = htons((uint16_t)port);
    if (fd < 0 || inet_pton(AF_INET, address, &at.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&at, sizeof at) != 0) {
        return -1;
    }
    return fd;
}

/* The TLS connection, checked twice: the chain by OpenSSL against the
 * trusted authorities, then the name by RFC 5922. NULL, with the reason
 * printed, when either says no. */
static SSL *secure(SSL_CTX *context, int fd, const char *domain)
{
    SSL *tls = SSL_new(context);
    SSL_set_fd(tls, fd);
    SSL_set_tlsext_host_name(tls, domain);
    if (SSL_connect(tls) != 1) {
        long verdict = SSL_get_verify_result(tls);
        if (verdict != X509_V_OK) {
            fprintf(stderr, "TLS: certificate refused: %s\n",
                    X509_verify_cert_error_string(verdict));
        } else {
            fprintf(stderr, "TLS: handshake failed: %s\n",
                    ERR_reason_error_string(ERR_get_error()));
        }
        SSL_free(tls);
        return NULL;
    }
    X509 *certificate = SSL_get1_peer_certificate(tls);
    const char *why = "no certificate";
    int matched = certificate != NULL && rfc5922_identity(certificate, domain, &why);
    X509_free(certificate);
    if (!matched) {
        fprintf(stderr, "TLS: certificate is not for %s: %s\n", domain, why);
        SSL_free(tls);
        return NULL;
    }
    return tls;
}

struct line {
    int registration_state;
    int registration_failure;
    int status_code;
    int settled;
};

static void on_event(const sipral_event_t *event, void *user_data)
{
    struct line *line = user_data;
    if (event->kind != SIPRAL_EVENT_KIND_REGISTRATION_CHANGED) {
        return;
    }
    line->registration_state = (int)event->payload.registration.state;
    line->registration_failure = (int)event->payload.registration.failure;
    line->status_code = (int)event->payload.registration.status_code;
    printf("registration: state %d, failure %d, status %d\n", line->registration_state,
           line->registration_failure, line->status_code);
    if (line->registration_state == SIPRAL_REGISTRATION_STATE_REGISTERED ||
        line->registration_state == SIPRAL_REGISTRATION_STATE_FAILED ||
        line->status_code >= 400) {
        line->settled = 1;
    }
}

static void address_of(int fd, int local, char *out, size_t capacity)
{
    struct sockaddr_in at;
    socklen_t len = sizeof at;
    char host[INET_ADDRSTRLEN];
    if (local) {
        getsockname(fd, (struct sockaddr *)&at, &len);
    } else {
        getpeername(fd, (struct sockaddr *)&at, &len);
    }
    inet_ntop(AF_INET, &at.sin_addr, host, sizeof host);
    snprintf(out, capacity, "%s:%u", host, ntohs(at.sin_port));
}

static void say_last_error(const char *what)
{
    char why[256];
    size_t len = 0;
    sipral_last_error_message(why, sizeof why, &len);
    fprintf(stderr, "%s: %.*s\n", what, (int)len, why);
}

/* Write everything the stack has queued onto the TLS connection. */
static int flush(sipral_handle_t stack, SSL *tls)
{
    static uint8_t out[SIPRAL_MESSAGE_BYTES];
    char destination[128];
    char source[128];
    for (;;) {
        sipral_transmit_t transmit;
        memset(&transmit, 0, sizeof transmit);
        transmit.size = sizeof transmit;
        transmit.data = out;
        transmit.capacity = sizeof out;
        transmit.destination = destination;
        transmit.destination_capacity = sizeof destination;
        transmit.source = source;
        transmit.source_capacity = sizeof source;
        if (sipral_stack_poll_transmit(stack, &transmit) != SIPRAL_STATUS_OK) {
            return 0;
        }
        if (transmit.len == 0) {
            return 1;
        }
        int wrote;
        while ((wrote = SSL_write(tls, out, (int)transmit.len)) <= 0 &&
               SSL_get_error(tls, wrote) == SSL_ERROR_WANT_WRITE) {
            usleep(1000);
        }
        if (wrote <= 0) {
            sipral_stack_transport_failed(stack, SIPRAL_TRANSPORT_MAIN,
                                          SIPRAL_TRANSPORT_ERROR_CONNECTION_RESET, now_ms());
            return 0;
        }
    }
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s <address> <port> <sip-domain> [ca-file]\n", argv[0]);
        return 64;
    }
    const char *domain = argv[3];
    setvbuf(stdout, NULL, _IOLBF, 0);
    SSL_CTX *context = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION);
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
    int trusted = argc > 4 ? SSL_CTX_load_verify_locations(context, argv[4], NULL)
                           : SSL_CTX_set_default_verify_paths(context);
    if (trusted != 1) {
        fprintf(stderr, "TLS: no trust anchors loaded\n");
        return 1;
    }

    int fd = connect_to(argv[1], atoi(argv[2]));
    if (fd < 0) {
        fprintf(stderr, "TCP: no connection to %s:%s\n", argv[1], argv[2]);
        return 1;
    }
    SSL *tls = secure(context, fd, domain);
    if (tls == NULL) {
        close(fd);
        return 2;
    }
    printf("TLS: %s, certificate accepted for %s\n", SSL_get_version(tls), domain);
    /* from here on a read never waits: a TLS 1.3 session ticket makes the
     * socket readable with no application data behind it */
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);

    char local[64];
    char remote[64];
    address_of(fd, 1, local, sizeof local);
    address_of(fd, 0, remote, sizeof remote);

    struct line line = { 0, 0, 0, 0 };
    uint8_t seed[32];
    uint8_t media_seed[32];
    if (!entropy(seed, sizeof seed) || !entropy(media_seed, sizeof media_seed)) {
        return 1;
    }
    sipral_stack_config_t config;
    memset(&config, 0, sizeof config);
    config.size = sizeof config;
    config.event_callback = on_event;
    config.event_user_data = &line;
    config.transport = SIPRAL_TRANSPORT_TLS;
    config.bind_address = local;
    config.bind_address_len = strlen(local);
    config.entropy = seed;
    config.entropy_len = sizeof seed;
    config.media_seed = media_seed;
    config.media_seed_len = sizeof media_seed;
    sipral_handle_t stack = SIPRAL_HANDLE_NONE;
    if (sipral_stack_create(&config, &stack) != SIPRAL_STATUS_OK ||
        sipral_stack_transport_bind(stack, SIPRAL_TRANSPORT_MAIN, 0, local, strlen(local), remote,
                                    strlen(remote), now_ms(), NULL) != SIPRAL_STATUS_OK) {
        say_last_error("stack");
        return 1;
    }

    char aor[256];
    char registrar[256];
    char contact[256];
    snprintf(aor, sizeof aor, "sips:sipral-example@%s", domain);
    snprintf(registrar, sizeof registrar, "sips:%s", domain);
    snprintf(contact, sizeof contact, "sips:sipral-example@%s;transport=tls", local);
    sipral_account_config_t account;
    memset(&account, 0, sizeof account);
    account.size = sizeof account;
    account.aor = aor;
    account.aor_len = strlen(aor);
    account.registrar = registrar;
    account.registrar_len = strlen(registrar);
    account.contact = contact;
    account.contact_len = strlen(contact);
    account.registrar_address = remote;
    account.registrar_address_len = strlen(remote);
    sipral_handle_t handle = SIPRAL_HANDLE_NONE;
    if (sipral_account_add(stack, &account, &handle) != SIPRAL_STATUS_OK ||
        sipral_account_register(stack, handle, now_ms()) != SIPRAL_STATUS_OK) {
        say_last_error("account");
        return 1;
    }

    uint64_t deadline = now_ms() + 40000;
    while (!line.settled && now_ms() < deadline) {
        sipral_poll_result_t polled;
        memset(&polled, 0, sizeof polled);
        polled.size = sizeof polled;
        sipral_stack_poll(stack, now_ms(), &polled);
        if (!flush(stack, tls)) {
            sipral_stack_poll(stack, now_ms(), NULL);
            break;
        }
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(fd, &readable);
        uint64_t wait = polled.has_deadline && polled.next_poll_in_ms < 100
                            ? polled.next_poll_in_ms : 100;
        struct timeval tv = { 0, (int)(wait * 1000) };
        if (SSL_pending(tls) == 0 && select(fd + 1, &readable, NULL, NULL, &tv) <= 0) {
            continue;
        }
        uint8_t in[4096];
        int got = SSL_read(tls, in, sizeof in);
        if (got > 0) {
            if (sipral_stack_receive_stream(stack, SIPRAL_TRANSPORT_MAIN, in, (size_t)got,
                                            now_ms()) != SIPRAL_STATUS_OK) {
                say_last_error("stream");
                break;
            }
        } else if (SSL_get_error(tls, got) != SSL_ERROR_WANT_READ) {
            /* an orderly close_notify is a close; anything else, a reset */
            if (SSL_get_error(tls, got) == SSL_ERROR_ZERO_RETURN) {
                printf("TLS: the server closed the connection\n");
                sipral_stack_stream_closed(stack, SIPRAL_TRANSPORT_MAIN, now_ms());
            } else {
                printf("TLS: the connection broke\n");
                sipral_stack_transport_failed(stack, SIPRAL_TRANSPORT_MAIN,
                                              SIPRAL_TRANSPORT_ERROR_CONNECTION_RESET, now_ms());
            }
            sipral_stack_poll(stack, now_ms(), NULL);
            break;
        }
    }

    sipral_stack_destroy(stack);
    SSL_shutdown(tls);
    SSL_free(tls);
    close(fd);
    SSL_CTX_free(context);
    return line.registration_state == SIPRAL_REGISTRATION_STATE_REGISTERED ? 0 : 3;
}
```

```text
$ sudo apt install libssl-dev        # Debian, Ubuntu; openssl-devel on Fedora
$ cc -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -Ibindings/c/include sip_tls.c \
    -Ltarget/debug -lsipral_ffi -Wl,-rpath,"$PWD/target/debug" -lssl -lcrypto -o sip_tls
```

What it printed, run against a local registrar that answers REGISTER over
TLS with each certificate it names, and against the lab's endpoint:

| Server's certificate | Run as | Printed |
|---|---|---|
| the lab's, trusted | `sip_tls 127.0.0.1 25061 turn.lab.sipral.test turn.pem` | `TLS: TLSv1.3, certificate accepted for turn.lab.sipral.test`, then `registration: state 2` and `state 3` (registered), exit 0 |
| the lab's, platform trust only | `sip_tls 127.0.0.1 25061 turn.lab.sipral.test` | `TLS: certificate refused: self-signed certificate`, exit 2; the server logged `tlsv1 alert unknown ca` |
| the lab's, another name | `sip_tls 127.0.0.1 25061 other.lab.sipral.test turn.pem` | `TLS: certificate is not for other.lab.sipral.test: no dNSName in subjectAltName names the domain, and wildcards do not count`, exit 2 |
| `DNS:*.lab.sipral.test` | `sip_tls 127.0.0.1 25061 turn.lab.sipral.test wild.pem` | the same refusal, for the wildcard |
| `URI:sip:lab.sipral.test, DNS:pbx.lab.sipral.test` | `... lab.sipral.test uri.pem` | accepted, registered |
| the same | `... pbx.lab.sipral.test uri.pem` | `certificate is not for pbx.lab.sipral.test: no sip: URI in subjectAltName names the domain` — the `dNSName` does not count once a `sip:` URI is there |
| the lab's, while trusting only another authority | `... turn.lab.sipral.test other-ca.pem` | `TLS: certificate refused: self-signed certificate`, exit 2 |
| the lab's coturn on 5349, trusted | `sip_tls $LAB 5349 turn.lab.sipral.test turn.pem` | accepted; coturn does not speak SIP, so the REGISTER goes unanswered and after 64·T1 the stack says `state 5, failure 3` (retrying, unreachable) |
| the lab's coturn, by its address | `sip_tls $LAB 5349 $LAB turn.pem` | `certificate is not for <address>` |
| a registrar that closes the connection after reading the REGISTER | trusted | `TLS: the connection broke`, then `registration: state 5, failure 3` |

When the check refuses, no stack is created, so nothing reaches the wire in
the clear. Once a stack
is running over a connection, the connection's end is told to it —
`sipral_stack_stream_closed` for a TLS close, `sipral_stack_transport_failed`
for anything else — and every transaction on it fails at the next poll,
which for a registration is `SIPRAL_REGISTRATION_STATE_RETRYING` with
`SIPRAL_REGISTRATION_FAILURE_UNREACHABLE`.

### TURN over TLS, in Python

```python
"""A relay over TLS on the lab's TURN server, through the Python layer.

turn_tls.py <server-address> <tls-port> <stun-port> <server-name> <user> <password> [ca-file]
"""

import asyncio
import socket
import ssl
import sys

from sipral import Stack
from sipral._sipral_cffi import lib
from sipral.enums import AudioMode, Nat, NatRelay, Transport


def route_to(host: str) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect((host, 9))
        return probe.getsockname()[0]


async def main() -> None:
    server, tls_port, stun_port, name, user, password = sys.argv[1:7]
    ca_file = sys.argv[7] if len(sys.argv) > 7 else None
    here = route_to(server)
    loop = asyncio.get_running_loop()
    with Stack(bind_host=here, loop=loop, audio=AudioMode.APPLICATION) as peer, Stack(
        bind_host=here,
        loop=loop,
        audio=AudioMode.APPLICATION,
        nat=Nat.STUN,
        stun_server=f"{server}:{stun_port}",
        turn_server=f"{server}:{tls_port}",
        turn_username=user,
        turn_password=password,
        turn_transport=Transport.TLS,
        turn_server_name=name,
        # only this authority; None trusts the platform's store instead
        turn_tls_context=ssl.create_default_context(cafile=ca_file) if ca_file else None,
    ) as stack:
        account = stack.add_account(
            f"sip:caller@{here}",
            registrar_address=peer.bind_address,
            contact=f"sip:caller@{stack.bind_address}",
        )
        # the media socket is mapped and relayed before the INVITE leaves
        call = stack.place_call(account, f"sip:callee@{peer.bind_address}", media_host=here)
        while True:
            event = await stack.events.get()
            if event.kind == lib.SIPRAL_EVENT_KIND_NAT_RELAY:
                relay = event.fields
                if relay["outcome"] == NatRelay.ALLOCATED:
                    print("relay allocated at", relay["relayed"])
                else:
                    print("no relay:", relay["reason"], "code", relay["code"])
                break
        call.hangup()
        call.close()


asyncio.run(main())
```

```text
$ PYTHONPATH=bindings/python SIPRAL_LIBRARY=target/debug \
    python3 turn_tls.py $LAB 5349 3478 turn.lab.sipral.test sipral "$TURN_PASSWORD" turn.pem
relay allocated at <LAB>:42016
$ ... turn_tls.py $LAB 5349 3478 turn.lab.sipral.test sipral "$TURN_PASSWORD"
no relay: the connection to the server closed code 0
$ ... turn_tls.py $LAB 5349 3478 other.lab.sipral.test sipral "$TURN_PASSWORD" turn.pem
no relay: the connection to the server closed code 0
$ ... turn_tls.py $LAB 5349 3478 turn.lab.sipral.test sipral wrong turn.pem
no relay: the server refused the credentials code 401
```

## Windows

**Trust anchors by default.** `SslStream` on Windows is SChannel over the
Windows certificate store: the machine's and the user's Trusted Root
Certification Authorities.

**Adding a private CA:** into the machine store, from an elevated prompt,
`certutil -addstore Root lab-ca.cer`, or in PowerShell
`Import-Certificate -FilePath lab-ca.cer -CertStoreLocation Cert:\LocalMachine\Root`;
`Cert:\CurrentUser\Root` for one user. A Python application on Windows gets
the same store: `ssl.create_default_context()` loads the system's root
store there.

**A private CA beside them** for SIP over TLS is
`SipralTlsTrust.PrivateAuthority(cert)`: where the platform refuses the
chain, the binding builds it again with the CA as a custom root, through
the intermediates the server sent (`SipralSignalling.cs`), so a CA that
signs through an intermediate is trusted beside the platform's anchors as
it is alone under `OnlyAuthority`.

**Pinning one authority:** `turnTrustedCertificates` — the binding then
builds the chain with `X509ChainTrustMode.CustomRootTrust` over those roots
alone (`SipralStack.cs`, `OpenTurnStream`). For SIP over TLS, the same
`SslClientAuthenticationOptions.CertificateChainPolicy` on the application's
own `SslStream`, followed by the RFC 5922 check:

```csharp
using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;

static class Rfc5922
{
    /// <summary>RFC 5922 §7.1-7.2: a "sip:" URI with no user part names the
    /// domain; a dNSName only when no such URI is present; the CN only when
    /// there is no subjectAltName; whole names, no wildcards.</summary>
    public static bool Names(X509Certificate2 certificate, string domain)
    {
        var san = certificate.Extensions["2.5.29.17"];
        if (san is null)
        {
            var cn = certificate.GetNameInfo(X509NameType.DnsName, forIssuer: false);
            return string.Equals(cn, domain, StringComparison.OrdinalIgnoreCase);
        }
        var uris = new List<string>();
        var dns = new List<string>();
        var names = new AsnReader(san.RawData, AsnEncodingRules.DER).ReadSequence();
        while (names.HasData)
        {
            var tag = names.PeekTag();
            if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 6)
            {
                var uri = names.ReadCharacterString(UniversalTagNumber.IA5String, tag);
                if (uri.StartsWith("sip:", StringComparison.OrdinalIgnoreCase) && !uri.Contains('@'))
                {
                    uris.Add(uri[4..]);
                }
            }
            else if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 2)
            {
                dns.Add(names.ReadCharacterString(UniversalTagNumber.IA5String, tag));
            }
            else
            {
                names.ReadEncodedValue();
            }
        }
        var candidates = uris.Count > 0 ? uris : dns;
        return candidates.Any(name => string.Equals(name, domain, StringComparison.OrdinalIgnoreCase));
    }
}
```

Run over the three certificates of the Linux table, it answered `True` for
`turn.lab.sipral.test` on the lab's certificate and `False` for another
name; `False` for `turn.lab.sipral.test` on the wildcard certificate and
`True` only for the literal `*.lab.sipral.test`; `True` for
`lab.sipral.test` and `False` for `pbx.lab.sipral.test` on the `sip:` URI
certificate.

### TURN over TLS, in C#

```csharp
// args: <server> <tls-port> <stun-port> <server-name> <user> <password> [ca-file]
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Sipral;

var (server, tlsPort, stunPort, name, user, password) = (args[0], args[1], args[2], args[3], args[4], args[5]);
string here;
using (var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
{
    probe.Connect(IPAddress.Parse(server), 9);
    here = ((IPEndPoint)probe.LocalEndPoint!).Address.ToString();
}

// the only authorities trusted for this server; null trusts the platform's store
X509Certificate2Collection? trusted = null;
if (args.Length > 6)
{
    trusted = new X509Certificate2Collection();
    trusted.ImportFromPemFile(args[6]);
}

using var peer = new SipralStack(bindHost: here, audio: SipralAudio.Application);
using var stack = new SipralStack(
    bindHost: here,
    audio: SipralAudio.Application,
    nat: SipralNat.Stun,
    stunServer: $"{server}:{stunPort}",
    turnServer: $"{server}:{tlsPort}",
    turnUsername: user,
    turnPassword: password,
    turnTransport: SipralTransport.Tls,
    turnServerName: name,
    turnTrustedCertificates: trusted);

var account = stack.AddAccount($"sip:caller@{here}", registrarAddress: peer.BindAddress);
using var call = stack.PlaceCall(account, $"sip:callee@{peer.BindAddress}", mediaHost: here);
using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(20));
await foreach (var e in stack.Events.WithCancellation(patience.Token))
{
    if (e.Relay is { } relay)
    {
        Console.WriteLine(relay.Outcome == SipralNatRelay.Allocated
            ? $"relay allocated at {relay.Relayed}"
            : $"no relay: {relay.Reason} (code {relay.Code})");
        break;
    }
}
call.Hangup();
```

```text
$ dotnet run -- $LAB 5349 3478 turn.lab.sipral.test sipral "$TURN_PASSWORD" turn.pem
relay allocated at <LAB>:42014
$ dotnet run -- $LAB 5349 3478 turn.lab.sipral.test sipral "$TURN_PASSWORD"
no relay: the connection to the server closed (code 0)
$ dotnet run -- $LAB 5349 3478 other.lab.sipral.test sipral "$TURN_PASSWORD" turn.pem
no relay: the connection to the server closed (code 0)
```

These runs were on macOS (.NET 10), where `SslStream` sits on Apple's TLS.
The same code runs over SChannel on Windows, where the default trust reads the
Windows store.

## macOS and iOS

**Trust anchors by default.** The system's roots, plus any root the user or
an administrator marked as trusted: in the keychain on macOS, through an
installed configuration profile on iOS.

**Adding a private CA:** on macOS,
`sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain lab-ca.pem`.
On iOS, install it in a configuration profile, then turn on full trust for
it under Settings, General, About, Certificate Trust Settings. The
certificate must list `serverAuth` among its extended key usages, or
Apple's TLS refuses it before anything else is checked.

**Pinning one authority:** `TurnServer.trustedCertificates`, as DER — the
binding then evaluates the chain against those anchors only
(`SecTrustSetAnchorCertificatesOnly`), with an SSL policy for the name
(`TurnConnection.swift`). For SIP over TLS, the same verify block on the
application's own `NWProtocolTLS.Options`.

**RFC 5922 on Apple platforms** needs the `subjectAltName` entries, and the
Security framework has no public call that returns them on iOS. So the Swift
layer hands the leaf's DER (`SecCertificateCopyData`), and the DER of every
certificate above it in the chain the Security framework built, to the
core's own reading, `sipral_certificate_check_domain_in_chain`, once the
Security framework has evaluated the chain ("What the platform checks, and
what RFC 5922 adds", above). An application that controls its SIP servers'
certificates goes further still by pinning the private authority that issues only them, so that no
certificate from a public authority is trusted in the first place.

**The networking component on iOS** hands the server's chain to `SecTrustEvaluateWithError` under the SSL
policy for the name, as `URLSession` does: what the device trusts, an
installed profile's authority included, is what the component trusts, and an
authority in `authority_pem` is an anchor beside them. The name is then read
by the same rules.

The Swift binding brings TLS on Apple platforms. On Linux reach the TURN
server over UDP or TCP; one asked for over TLS there is refused
(`TurnConnection.swift`).

### TURN over TLS, in Swift

```swift
// args: <local-address> <server> <tls-port> <stun-port> <server-name> <user> <password> [ca.der]
import Foundation
import Sipral

let arguments = CommandLine.arguments
let (here, server, tlsPort, stunPort, name, user, password) =
    (arguments[1], arguments[2], arguments[3], arguments[4], arguments[5], arguments[6], arguments[7])
// DER, one certificate per entry: these roots and nothing else, or the system's when empty
let anchors = arguments.count > 8 ? [[UInt8](try Data(contentsOf: URL(fileURLWithPath: arguments[8])))] : []

let turn = TurnServer(
    address: "\(server):\(tlsPort)", username: user, password: password,
    transport: .tls, serverName: name, trustedCertificates: anchors
)
let peer = try SipralStack(audio: .application, bindHost: here)
let stack = try SipralStack(audio: .application, bindHost: here, stunServer: "\(server):\(stunPort)", turn: turn)
let events = stack.events()  // asked for before the call, so the relay's event is in it
let account = try stack.addAccount(aor: "sip:caller@\(here)", registrarAddress: peer.bindAddress)
let call = try stack.placeCall(account: account, target: "sip:callee@\(peer.bindAddress)", mediaHost: here)
for await event in events {
    guard let relay = event.relayData else { continue }
    if relay.outcome == .allocated {
        print("relay allocated at \(relay.relayed ?? "")")
    } else {
        print("no relay: \(relay.reason ?? "") (code \(relay.code))")
    }
    break
}
try call.hangup()
stack.close()
peer.close()
```

```text
$ openssl x509 -in turn.pem -outform der -out turn.der
$ swift run TurnTls <this host's address> $LAB 5349 3478 turn.lab.sipral.test sipral "$TURN_PASSWORD" turn.der
relay allocated at <LAB>:42007
$ swift run TurnTls <this host's address> $LAB 5349 3478 turn.lab.sipral.test sipral "$TURN_PASSWORD"
no relay: the connection to the server closed (code 0)
$ swift run TurnTls <this host's address> $LAB 5349 3478 other.lab.sipral.test sipral "$TURN_PASSWORD" turn.der
no relay: the connection to the server closed (code 0)
```

## Android

**Trust anchors by default.** `SSLSocketFactory.getDefault()` — what the
Kotlin binding uses when `sslSocketFactory` is null — trusts the system's
CA store. Since Android 7 (API 24), a CA the user installed is not trusted
by an app that targets that level or later unless the app says so. The
networking component reads the same system store from its directory,
`/system/etc/security/cacerts`, or from Android 14 the updatable Conscrypt
module's `/apex/com.android.conscrypt/cacerts`; a user-installed CA is not in
it, and one the user turned off in Settings still is, since that list is the
system's alone to read. A private CA goes in `authority_pem`.

**Adding a private CA:** either ship it with the app and name it in the
network security configuration (`res/xml/network_security_config.xml`, a
`<trust-anchors>` with `<certificates src="@raw/lab_ca"/>`, referenced from
the manifest's `android:networkSecurityConfig`), or let user-installed
authorities in with `<certificates src="user"/>`. On a desktop JVM the store
is the runtime's `cacerts`, and `keytool -importcert -cacerts -alias lab -file lab-ca.pem`
adds one.

**Pinning one authority:** a factory over a `TrustManagerFactory` holding
that certificate alone, handed over as `sslSocketFactory`. The binding
keeps endpoint identification at `HTTPS` and sets the SNI name either way
(`SipralClient.kt`, `openTurnStream`). For SIP over TLS, the same factory on
the application's own `SSLSocket`, then the RFC 5922 check:

```kotlin
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal

/** RFC 5922 §7.1-7.2: a "sip:" URI with no user part names the domain; a
 * dNSName only when no such URI is present; the CN only when there is no
 * subjectAltName; whole names, no wildcards. */
fun namesSipDomain(certificate: X509Certificate, domain: String): Boolean {
    val alternatives = certificate.subjectAlternativeNames
    if (alternatives == null) {
        val cn = certificate.subjectX500Principal.getName(X500Principal.RFC2253)
            .split(',').map { it.trim() }.firstOrNull { it.startsWith("CN=", ignoreCase = true) }?.substring(3)
        return cn.equals(domain, ignoreCase = true)
    }
    // entry[0] is the GeneralName tag: 2 dNSName, 6 uniformResourceIdentifier
    val uris = alternatives.filter { it[0] == 6 }.map { it[1] as String }
        .filter { it.startsWith("sip:", ignoreCase = true) && '@' !in it }.map { it.substring(4) }
    val dns = alternatives.filter { it[0] == 2 }.map { it[1] as String }
    return (uris.ifEmpty { dns }).any { it.equals(domain, ignoreCase = true) }
}
```

Over the three test certificates it gave the same answers as the C# check.

### TURN over TLS, in Kotlin

```kotlin
import java.io.File
import java.security.KeyStore
import java.security.cert.CertificateFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.sipral.SipralNatRelay
import org.sipral.SipralTransport
import org.sipral.idiomatic.SipralAudioMode
import org.sipral.idiomatic.SipralClient
import org.sipral.idiomatic.SipralTurnServer
import org.sipral.idiomatic.relayOf

/** Trust the authorities in one PEM file, and nothing else. */
fun trustingOnly(pem: File): SSLSocketFactory {
    val anchors = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
    pem.inputStream().use { input ->
        CertificateFactory.getInstance("X.509").generateCertificates(input).forEachIndexed { i, cert ->
            anchors.setCertificateEntry("anchor-$i", cert)
        }
    }
    val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(anchors) }
    return SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }.socketFactory
}

// args: <server> <tls-port> <stun-port> <server-name> <user> <password> [ca-file]
fun main(args: Array<String>) = runBlocking {
    val (server, tlsPort, stunPort, name, user, password) = args
    val here = java.net.DatagramSocket().use { probe ->
        probe.connect(java.net.InetSocketAddress(server, 9))
        probe.localAddress.hostAddress
    }
    val turn = SipralTurnServer(
        address = "$server:$tlsPort",
        username = user,
        password = password,
        transport = SipralTransport.TLS,
        serverName = name,
        // null: the platform's default trust
        sslSocketFactory = args.getOrNull(6)?.let { trustingOnly(File(it)) },
    )
    val peer = SipralClient.open(audio = SipralAudioMode.Application, bindHost = here)
    val client = SipralClient.open(
        audio = SipralAudioMode.Application, bindHost = here, stunServer = "$server:$stunPort", turn = turn,
    )
    // subscribed before the call is placed: events is a hot flow, and
    // placeCall returns only once the relay has been asked for and answered
    val relay = async(start = CoroutineStart.UNDISPATCHED) { client.events.first { relayOf(it) != null }.let { relayOf(it)!! } }
    val account = client.addAccount(aor = "sip:caller@$here", registrarAddress = peer.bindAddress)
    val call = client.placeCall(account, "sip:callee@${peer.bindAddress}", mediaHost = here)
    val said = withTimeout(20_000) { relay.await() }
    if (said.outcome == SipralNatRelay.ALLOCATED.value.toLong()) {
        println("relay allocated at ${said.relayed}")
    } else {
        println("no relay: ${said.reason} (code ${said.code})")
    }
    call.hangup()
    client.close()
    peer.close()
}

private operator fun <T> Array<T>.component6(): T = this[5]
```

```text
$ java -Djava.library.path=<libsipral_jni> -cp <classes>:kotlin-stdlib.jar:kotlinx-coroutines-core-jvm.jar \
    TurnTlsKt $LAB 5349 3478 turn.lab.sipral.test sipral "$TURN_PASSWORD" turn.pem
relay allocated at <LAB>:42012
$ ... TurnTlsKt $LAB 5349 3478 turn.lab.sipral.test sipral "$TURN_PASSWORD"
no relay: the connection to the server closed (code 0)
$ ... TurnTlsKt $LAB 5349 3478 other.lab.sipral.test sipral "$TURN_PASSWORD" turn.pem
no relay: the connection to the server closed (code 0)
```

These ran on a desktop JVM, with the same `javax.net.ssl` classes Android
uses.

## SIP over TLS in the four layers

A stack created with `signalling` set to TCP or TLS makes one connection to
`signalling_server` (`signallingServer`) — the registrar or the outbound
proxy — before its constructor returns, binds it as the main transport
with both ends named (`sipral_stack_transport_bind`), and from then on
writes every message the stack produces on it and hands everything read off
it to `sipral_stack_receive_stream`. Every account and every call on the
stack share it, whatever address they name: the server it reaches is the
outbound proxy. A `Contact` the layer writes carries `;transport=tls` or
`;transport=tcp`, so that the server's INVITE comes back on the same
connection. The trust is one of the three this document gives for every
platform, or a pinned certificate:

| | Python | .NET | Kotlin | Swift |
|---|---|---|---|---|
| The platform's authorities | `TlsTrust.platform()` (the default) | `SipralTlsTrust.Platform` (the default) | `SipralTlsTrust.Platform` (the default) | `.platform` (the default) |
| A private CA beside them | `TlsTrust.private_authority(cafile)` | `SipralTlsTrust.PrivateAuthority(cert)` | `SipralTlsTrust.PrivateAuthority(cert)` | `.privateAuthority(der)` |
| One authority and no other | `TlsTrust.only_authority(cafile)` | `SipralTlsTrust.OnlyAuthority(cert)` | `SipralTlsTrust.OnlyAuthority(cert)` | `.onlyAuthority(der)` |
| One certificate, by its fingerprint | `TlsTrust.pinned(fingerprint)` | `SipralTlsTrust.Pinned(fingerprint)` | `SipralTlsTrust.Pinned(fingerprint)` | `try .pinned(fingerprint)` |

The check is always on, and Python's `TlsTrust.from_context`
refuses a context that does not verify the server. A pinned trust reads the
fingerprint in the forms "A PBX's own certificate, pinned" lists and
compares the SHA-256 of the leaf the server presented in constant time,
inside the platform's own certificate check, with the rules of that section:
no chain, name or date is consulted, and another certificate is refused as
untrusted, `the server's certificate is not the pinned one`. The layer runs
the comparison itself, with the platform's SHA-256, because the first
connection is made before the stack, and so before any account, exists;
an account's own `tls_pin` and `sipral_account_check_certificate` remain
the verdict for an application that runs the account's TLS itself. The
React Native client takes it as `tlsPin` beside `signalling: 'tls'`. The name checked is
`tls_server_name` (`tlsServerName`), the host part of the server's address
when it is left out.

**An account on a TLS connection of its own.** On a stack that signals over
UDP, an account added with its own stream protocol (`stream_protocol` in
Python, the account's transport in the other layers, the Dart layer
included) gets a connection of its own to its own server, which the layer
opens, binds and opens again when it closes (`docs/04-ua.md`, "A server by
its name, a flow kept open, an address a peer can reach"). Over TLS that
connection is held to the account's `tls_pin` when it has one, by the
library's own verdict (`sipral_account_check_certificate`), and to the
stack's trust otherwise — the platform's authorities in the Dart layer —
under `tls_server_name` or the server's host. The Kotlin layer, like the
networking component, takes the domain of the account's `serverUri` before
the address it was located at, when the application gives no
`tlsServerName`: the SIP domain the user configured, not the host an SRV
record named (RFC 5922 §7.3), which is often an address the certificate
does not carry.

**When the connection fails.** The first attempt is made before the
constructor returns and every later one on a thread of the layer's own;
each one that fails is told to the stack with
`sipral_stack_transport_failed_with`, carrying the TLS library's reason and its
own sentence, and arrives as `SIPRAL_EVENT_KIND_TRANSPORT_FAILED`. The
layer tries again one second after a loss, twice as long after each attempt
that fails, up to thirty seconds. Once connected again it points every
account without a `Contact` of its own at the new connection's address
(`sipral_account_rebind`) and registers again every account that was
registering, rather than leave it to the next back-off. A registration asked
for while the connection is down is kept for then; a call placed meanwhile
is refused with `SIPRAL_STATUS_TRANSPORT_DOWN`. A connection the server
closes is told with `sipral_stack_stream_closed` and is raised with
`SIPRAL_TRANSPORT_ERROR_CLOSED`. A connection the stack itself let go of —
one that answered keep-alive pings and then left one unanswered for ten
seconds (RFC 5626 §4.4.1), or one that carried bytes no message starts
with — arrives as `SIPRAL_EVENT_KIND_TRANSPORT_FAILED` on
`SIPRAL_TRANSPORT_MAIN` with the socket still open in the layer: the layer
closes it after that poll, says nothing more to the stack, and connects
again the same way.

How each platform's error becomes a `SipralTlsFailure`:

| | Python (`ssl`) | .NET (`SslStream`) | Kotlin (`SSLSocket`) | Swift (Network.framework) |
|---|---|---|---|---|
| `UNTRUSTED` | `SSLCertVerificationError` with any other verification code (self-signed, unknown issuer) | `RemoteCertificateChainErrors` with `UntrustedRoot`, `PartialChain` or a bad signature in the chain | the trust managers refuse the chain (PKIX path building or validation) | `SecTrustEvaluateWithError` fails with any other code |
| `NAME_MISMATCH` | verification code 62 or 64 (`X509_V_ERR_HOSTNAME_MISMATCH`, `..._IP_ADDRESS_MISMATCH`) | `RemoteCertificateNameMismatch` | the chain is trusted and no `subjectAltName` names the server | `errSecHostNameMismatch` |
| `EXPIRED` | verification code 10 or 9 (expired, not yet valid) | `NotTimeValid` or `NotTimeNested` in the chain status | `CertificateExpiredException`, `CertificateNotYetValidException` | `errSecCertificateExpired`, `errSecCertificateNotValidYet` |
| `HANDSHAKE_REFUSED` | any other `SSLError` during the handshake | any other `AuthenticationException` or `IOException` during it | any other `SSLException` during it | `NWError.tls` with no certificate verdict |
| `NONE`, refused | `ConnectionRefusedError` | `SocketError.ConnectionRefused` | `ConnectException` | `ECONNREFUSED`, or a reset before the connection was ready |

Swift takes its TLS from Network.framework, on Apple platforms. On Linux use
`.tcp`, on a plain socket; a stack asked for `.tls` there throws
`.notSupported`.

**In the lab.** `scripts/lab.sh tls` gives Asterisk three TLS listeners for
the step alone (`interop/tls/`), each with a certificate a lab authority
made for the run signed: 5061 for `asterisk.lab.sipral.test`, 5062 for
`wrong.lab.sipral.test`, 5063 for the right name, expired in 2020. The
Python, Kotlin and .NET agents are each run against 5061 trusting the
platform's authorities alone, then against 5062 and 5063 trusting only the
lab's, and then against 5061 trusting only the lab's, where they register
and Asterisk calls them on that connection. What they printed, one run on
the lab VM:

```text
probe 5061: transport failed error=connection_reset tls=untrusted: CERTIFICATE_VERIFY_FAILED: unable to get local issuer certificate
probe 5062: transport failed error=connection_reset tls=name_mismatch: CERTIFICATE_VERIFY_FAILED: Hostname mismatch, certificate is not valid for 'asterisk.lab.sipral.test'.
probe 5063: transport failed error=connection_reset tls=expired: CERTIFICATE_VERIFY_FAILED: certificate has expired
```

(Python). Kotlin said `unable to find valid certification path to
requested target`, `no subjectAltName of the certificate names
asterisk.lab.sipral.test` and `NotAfter: Thu Jan 02 00:00:00 UTC 2020`;
.NET said `RemoteCertificateChainErrors; unable to get local issuer
certificate`, `RemoteCertificateNameMismatch` and
`RemoteCertificateChainErrors; certificate has expired`. Each then registered over TLS, Asterisk's
contact for it read `;transport=tls`, and the call Asterisk placed to it
was answered and carried the dialplan's `#` and audio both ways. The Swift
agent did the same over TCP.

## A client certificate

A server can admit only clients that present a certificate its own
authority issued: Asterisk with `verify_client=yes` and
`require_client_cert=yes` on a TLS transport, an SBC or a carrier's proxy
doing mutual TLS (RFC 8446 §4.3.2 and §4.4.2, RFC 5246 §7.4.4 and §7.4.6).
The certificate is the TLS library's to present, as the server's is its to
check, so it is presented by whoever opens the connection — the C
application, or the binding — and its private key stays wherever the
platform keeps keys and signs with them there:

| Layer | Takes | Where the key is | Presented on |
|---|---|---|---|
| C | whatever its TLS library loads; `interop/tls/client-cert.c` with OpenSSL | a file, or a token or TPM through an OpenSSL provider | the connections the application opens |
| Swift (iOS, macOS) | `ClientIdentity`: a `SecIdentity`, a certificate with a `SecKey` (`SecIdentityCreate`), or a Keychain label looked up before each connection | the Secure Enclave or the Keychain | `SipralStack(tlsClientIdentity:)`, `addAccount(tlsClientIdentity:)`, `TurnServer(clientIdentity:)` |
| Kotlin (Android, JVM) | `SipralClientCertificate.androidKeystore(alias)`, or `.keyStore(store, alias, password)` for any `KeyStore` | Android Keystore (TEE or StrongBox), or the JVM's `KeyStore` | `clientCertificate` on `SipralClient.open`, `addAccount` and `SipralTurnServer` |
| .NET | `SipralClientCertificate` over an `X509Certificate2` and its intermediates, or `SipralClientCertificate.FromPemFiles` | CNG on Windows (a persisted key: SChannel cannot sign with an ephemeral one), the Keychain on macOS, a file on Linux | `tlsClientCertificate` on the stack and `AddAccount`, `turnClientCertificate` |
| Python | `TlsClientCertificate(certfile, keyfile, password)` | PEM files | `tls_client_certificate` on the stack and `add_account`, `turn_tls_client_certificate` |
| Dart | `SipralClientCertificate.pem(chain, key)` or `.files(chainPath, keyPath)` | PEM | `addAccount(clientCertificate:)`, or `SipralStack.open(clientCertificate:)` for every account that names none: Dart opens TLS only on an account's own connection |
| Node.js | `ClientCertificate`: `{ cert, key, passphrase }` or `{ pfx, passphrase }` | PEM or PKCS#12 | `clientCertificate` on the stack and the account, `turnClientCertificate` |

Python, Dart and Node.js take the certificate and key in the forms their TLS
libraries load, so keep those files readable by the application alone. Every layer presents the certificate
when the server asks for one and only then, sends the intermediates after
the leaf, and never turns the server's own check off for it.

**One certificate, one connection.** A connection presents one certificate,
and a server that admits clients by certificate takes every request on it as
from the user that certificate names. So two accounts at one server, even
with one name and one pin, share a connection only when they present the
same certificate: an account given one of its own gets a connection of its
own, and one given none shares the connection presenting the stack's. Each
layer tells certificates apart by a tag it derives the same way every time
and gives the stack with the account
(`sipral_account_config_t::tls_client_tag`, `08-ffi.md`, "What ABI 1.12
added"); the stack asks for a connection per tag, and the layer presents the
certificate whose tag it is:

| Layer | The tag |
|---|---|
| Swift | the SHA-256 of the leaf's DER; for `ClientIdentity.keychain(label:)`, of the label |
| Kotlin | the SHA-256 of the leaf for `.keyStore(...)`; of the alias for `.androidKeystore(alias)` |
| .NET | the SHA-256 of the leaf's DER |
| Python | the SHA-256 of the absolute paths of `certfile` and `keyfile` |
| Dart | a number given to each `SipralClientCertificate` object: accounts share a connection when given the same object |
| Node.js | the SHA-256 of `cert`, or of `pfx` |

The networking component presents the one certificate it was given on every
connection it opens; for a certificate per account, use a language layer's
connections or the application's own.

**What can go wrong, and how it is told.** Each binding checks the
certificate before every attempt and reads what the server says about it
after; each outcome reaches the stack through
`sipral_stack_transport_failed_with` as its own `SipralTlsFailure`, and
arrives as `SIPRAL_EVENT_KIND_TRANSPORT_FAILED` (`08-ffi.md`, "A client
certificate"):

| `tls` | When | The connection |
|---|---|---|
| `CLIENT_KEY_UNAVAILABLE` (7) | the key cannot be found, read or used — no such identity or alias, a file that does not load, a key that is not the certificate's, the Keychain or the Keystore refusing while the device is locked, a key that would not sign during the handshake | not made, when it is known before; `error` `OTHER` |
| `CLIENT_CERTIFICATE_EXPIRED` (8) | the certificate is out of its dates, read before connecting; or the server's `certificate_expired` (45) | not made, when known before; `error` `OTHER` |
| `CLIENT_CERTIFICATE_REQUIRED` (5) | no certificate was presented and the server said so: `certificate_required` (116), any other certificate alert, or `handshake_failure` (40) once its CertificateRequest was seen | made and refused; `error` `CONNECTION_RESET` |
| `CLIENT_CERTIFICATE_REFUSED` (6) | the one presented was refused: `bad_certificate` (42), `unsupported_certificate` (43), `certificate_revoked` (44), `certificate_unknown` (46), `unknown_ca` (48), `access_denied` (49) | made and refused; `error` `CONNECTION_RESET` |

The server's own certificate keeps its reasons: `EXPIRED` (3) is the
server's certificate out of its dates as this end checked it, and
`CLIENT_CERTIFICATE_EXPIRED` is this end's as the server or this end read
it; a binding never confuses the local check with an alert it received.

**TLS 1.3 says no late.** At TLS 1.2 the server's verdict on a client
certificate ends the handshake. At TLS 1.3 the client sends its
certificate with its Finished and its handshake is over at once; the
server's alert comes one round trip after, as the first thing read on what
looked like an open connection. A REGISTER written in between reaches
a server that closes with it unread, which resets the connection and loses the
alert. Sipral's layers keep the reason: at TLS
1.3 a layer holds a new connection before handing it to the stack — when the
server asked for a certificate or one is presented (Swift, Kotlin, .NET),
after every TLS 1.3 handshake (Python and Node.js, which cannot see the
request), or after every TLS handshake (Dart, which cannot see the version
either) — for
twice the time the handshake took, at least 250 ms and at most 3 s; an alert
in that window fails the connection with its reason, anything else that
arrives is kept for the stack, and silence is acceptance. An alert later
still is read off the connection's first failure and told the same way. The
C program reads once more after a failed write, because OpenSSL sees an
alert only when it reads it.

**Seeing the server ask.** `handshake_failure` alone means nothing about
certificates; it is read as `CLIENT_CERTIFICATE_REQUIRED` only by a layer
that saw the server's CertificateRequest — Swift through Network.framework's
challenge block, Kotlin through its key manager, .NET through its selection
callback, C through `SSL_CTX_set_cert_cb`. Python's `ssl`, Dart's
`SecureSocket` and Node.js's `tls` show no such step, so there a TLS 1.2
server that ends the handshake with `handshake_failure` for a missing
certificate is `HANDSHAKE_REFUSED`. TLS 1.3's `certificate_required` is
read everywhere.

**Refused in silence.** Asterisk refuses a certificate its authority did
not sign without saying so: it finishes the handshake, then closes the
connection cleanly, with no alert and before answering anything. Kotlin,
.NET and the C program read a server that asked for a certificate and then
closed that way as `CLIENT_CERTIFICATE_REQUIRED` or
`CLIENT_CERTIFICATE_REFUSED`, by whether one was presented; Python, which
cannot see the request, reads a close before any answer on a connection
that presented one as `CLIENT_CERTIFICATE_REFUSED`. Either way `detail`
says that no alert came.

How each platform says it:

| | OpenSSL (C, Python, Node.js; .NET on Linux) | Apple (Swift; .NET on macOS) | JSSE and Conscrypt (Kotlin) |
|---|---|---|---|
| an alert received | `SSL_CB_READ_ALERT` in the info callback (C); the reason, such as `TLSV13_ALERT_CERTIFICATE_REQUIRED`, `SSLV3_ALERT_BAD_CERTIFICATE`, `TLSV1_ALERT_UNKNOWN_CA` (Python's `SSLError.reason`, Node's `ERR_SSL_*` code, .NET's message) | `NWError.tls` with `errSSLPeerBadCert` (-9825), `errSSLPeerCertUnknown` (-9829), `errSSLPeerUnknownCA` (-9831), `errSSLPeerAccessDenied` (-9832), `errSSLCertificateRequired` (-9863), `errSSLPeerCertExpired` (-9828), `errSSLPeerHandshakeFail` (-9824) | `Received fatal alert: certificate_required` and the like (JSSE); `TLSV13_ALERT_CERTIFICATE_REQUIRED` and the like (Conscrypt, on Android) |
| a key that would not sign | the key does not load, or does not match (`SSL_CTX_check_private_key`) | `errSSLHandshakeFail` (-9858) on this end once the server had asked, or a Keychain status such as `errSecInteractionNotAllowed` | `UserNotAuthenticatedException`, `KeyPermanentlyInvalidatedException`, `InvalidKeyException` or `SignatureException` in the cause |

What a Network.framework server on macOS sent, as the Swift tests saw it: with no certificate, `certificate_unknown` (-9829) at TLS 1.3 and
`handshake_failure` (-9824) at TLS 1.2, after its CertificateRequest; with a
certificate another authority signed, `bad_certificate` (-9825) at both. An
OpenSSL server sent `certificate_required` at TLS 1.3, `handshake_failure`
at TLS 1.2, and `unknown_ca` for the other authority's. .NET on macOS speaks
TLS 1.2 at most and read those as -9824, -9831 and, for an expired one the
server judged, -9828. SChannel's codes on Windows — `SEC_E_CERT_EXPIRED`,
`SEC_E_CERT_UNKNOWN`, `SEC_E_ILLEGAL_MESSAGE` once the server asked,
`SEC_E_NO_CREDENTIALS` for the key — are mapped from Microsoft's
documentation.

**TURN over TLS.** The Swift, Kotlin, .NET, Python and Node.js layers present their
client certificate to a TURN server over TLS too. The relay's outcome keeps
its reason (`the connection to the server closed`): a TURN server that
refuses the certificate is a relay that is not made, as any refused
connection is, and the call goes on without it.

**In the lab.** `scripts/lab.sh tls` gives Asterisk two more listeners
(`interop/tls/pjsip_local.conf`), both presenting 5061's certificate and
both with `verify_client=yes`, `require_client_cert=yes` and the lab
authority as `ca_list_file`: 5064 at TLS 1.3 and 5065 at TLS 1.2. The run
makes, beside the server's certificates, a client certificate the lab
authority signs, one it signs that expired in 2020, and one a second
authority signs. The Python, Kotlin and .NET agents are run against 5064
with no certificate, the second authority's and the expired one, and say
which each was; then they register with the lab's and Asterisk calls them.
`interop/tls/client-cert.c` does the same against 5065 through the C ABI,
and with a key that is not the certificate's.

Run on macOS against a registrar of Python's `ssl` that required a
certificate the lab's way of making them signed, at TLS 1.3 and then 1.2
(OpenSSL 4.0 on both ends), the program printed, from the event the stack
raised each time:

```text
TLS 1.3, none:     transport failed error=connection_reset tls=client_certificate_required: tlsv13 alert certificate required
TLS 1.3, client:   registered
TLS 1.3, stranger: transport failed error=connection_reset tls=client_certificate_refused: tlsv1 alert unknown ca
TLS 1.3, expired:  transport failed error=other tls=client_certificate_expired: the client certificate is out of its dates
TLS 1.3, wrong:    transport failed error=other tls=client_key_unavailable: key values mismatch
TLS 1.2, none:     transport failed error=connection_reset tls=client_certificate_required: ssl/tls alert handshake failure
TLS 1.2, client:   registered
TLS 1.2, stranger: transport failed error=connection_reset tls=client_certificate_refused: tlsv1 alert unknown ca
TLS 1.2, expired:  transport failed error=other tls=client_certificate_expired: the client certificate is out of its dates
TLS 1.2, wrong:    transport failed error=other tls=client_key_unavailable: key values mismatch
```

## What the application sees when TLS fails

| What went wrong | SIP over TLS (the C sample) | SIP over TLS (every binding) | TURN over TLS (every binding) |
|---|---|---|---|
| No trusted authority behind the certificate | the TLS library's reason (OpenSSL: `self-signed certificate`, `unable to get local issuer certificate`); no stack is bound to the connection | `SIPRAL_EVENT_KIND_TRANSPORT_FAILED`, `tls` `SIPRAL_TLS_FAILURE_UNTRUSTED`, `detail` the library's sentence; tried again | `SIPRAL_EVENT_KIND_NAT_RELAY`, outcome failed, code 0, reason `the connection to the server closed`; the call goes on without a relay |
| The name does not match | the RFC 5922 check's reason | the same event, `SIPRAL_TLS_FAILURE_NAME_MISMATCH` | the same event, the same reason |
| The certificate has expired | the TLS library's reason | the same event, `SIPRAL_TLS_FAILURE_EXPIRED` | the same event, the same reason |
| The server does not speak TLS there | the TLS library's reason | the same event, `SIPRAL_TLS_FAILURE_HANDSHAKE_REFUSED` | the same event, the same reason |
| Nothing listens there | `connect` refused | the same event, `SIPRAL_TRANSPORT_ERROR_CONNECTION_REFUSED` and no TLS reason | outcome failed, code 0 |
| A wildcard certificate for a SIP domain | refused by the RFC 5922 check | accepted: the HTTPS rules | accepted: HTTPS rules apply to a TURN server |
| Trusting only another authority | as "no trusted authority" | as "no trusted authority" | as "no trusted authority" |
| The server requires a client certificate and none is set | `interop/tls/client-cert.c`: the alert, told to the stack | `SIPRAL_EVENT_KIND_TRANSPORT_FAILED`, `SIPRAL_TLS_FAILURE_CLIENT_CERTIFICATE_REQUIRED`; tried again | outcome failed, code 0 |
| The server refuses the client certificate | the same, `CLIENT_CERTIFICATE_REFUSED` | the same event, `SIPRAL_TLS_FAILURE_CLIENT_CERTIFICATE_REFUSED` | outcome failed, code 0 |
| The client certificate has expired, or its key cannot be used | found before connecting; `CLIENT_CERTIFICATE_EXPIRED` or `CLIENT_KEY_UNAVAILABLE` | the same event, `SIPRAL_TLS_FAILURE_CLIENT_CERTIFICATE_EXPIRED` or `SIPRAL_TLS_FAILURE_CLIENT_KEY_UNAVAILABLE`, nothing connected; tried again | no relay, nothing connected |
| The TURN credential is wrong | — | — | outcome failed, code 401, reason `the server refused the credentials` |
| The connection drops later | `sipral_stack_transport_failed` or `sipral_stack_stream_closed`; a registration goes to retrying, failure unreachable | the same, told by the binding and raised as the event with `SIPRAL_TRANSPORT_ERROR_CLOSED` or the reset; connected again and registered again | a relay still being made fails as above; a call that had one keeps the paths that need none (`sipral_stack_turn_closed`) |
| The server never answers | the transaction times out after 64·T1 (32 seconds); retrying, unreachable | the connection times out after five seconds: `SIPRAL_TRANSPORT_ERROR_TIMED_OUT`, tried again | outcome failed, code 0 |

The SIP reasons are the TLS library's, mapped as the table in "SIP over TLS
in the four layers" says and carried in
`sipral_transport_failed_event_t` (`crates/sipral-ffi/src/transport.rs`).
The TURN reasons are the stack's (`crates/sipral-nat/src/turn/client.rs`,
`TurnError`'s `Display`), carried in `sipral_nat_relay_event_t::reason`
(`crates/sipral-ffi/src/nat.rs`). For a TURN server an untrusted certificate,
a wrong name and a refused port all arrive as "the connection to the server
closed". To tell a user which it was, connect to the TURN server from the
application with the same trust settings and read the TLS library's reason
there.
