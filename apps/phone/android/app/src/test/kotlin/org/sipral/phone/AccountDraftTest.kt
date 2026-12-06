// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The account form: what it accepts, what it says when it does not, and
// what the stack is given from it.

package org.sipral.phone

import org.testng.Assert.assertEquals
import org.testng.Assert.assertNull
import org.testng.Assert.assertTrue
import org.testng.annotations.Test

class AccountDraftTest {
    private val minimal = AccountDraft(server = "sip.example.com", username = "100", password = "secret")

    private fun ready(draft: AccountDraft): SipAccount =
        (draft.check() as? AccountDraft.Checked.Ready)?.account ?: throw AssertionError("refused: ${draft.check()}")

    private fun wrong(draft: AccountDraft): String =
        (draft.check() as? AccountDraft.Checked.Wrong)?.text ?: throw AssertionError("accepted: ${draft.check()}")

    @Test
    fun aServerAUsernameAndAPasswordAreAnAccount() {
        val account = ready(minimal)
        assertEquals(account.aor, "sip:100@sip.example.com")
        assertEquals(account.registrarUri, "sip:sip.example.com")
        assertEquals(account.connectTo, "sip.example.com:5060")
        assertEquals(account.effectiveAuthUser, "100")
        assertEquals(account.keepAliveMs, 25_000L)
        assertEquals(account.shortName, "100@sip.example.com")
    }

    @Test
    fun theServerFieldTakesAPortAPrefixAndCapitals() {
        val account = ready(minimal.copy(server = " SIP:PBX.Example.com:5080 "))
        assertEquals(account.host, "pbx.example.com")
        assertEquals(account.port, 5080)
        assertEquals(account.connectTo, "pbx.example.com:5080")
        assertEquals(account.aor, "sip:100@pbx.example.com")
        assertEquals(serverOf("[2001:db8::1]:5062"), "[2001:db8::1]" to 5062)
        assertNull(serverOf("pbx.example.com:99999"))
        assertNull(serverOf("100@pbx.example.com"))
        assertNull(serverOf("https://pbx.example.com"))
    }

    @Test
    fun tlsHasItsOwnPortAndTheTransportInTheRegistrar() {
        val account = ready(minimal.copy(transport = Transport.TLS, encryption = Encryption.REQUIRED))
        assertEquals(account.connectTo, "sip.example.com:5061")
        assertEquals(account.registrarUri, "sip:sip.example.com;transport=tls")
        assertEquals(account.encryption, Encryption.REQUIRED)
    }

    @Test
    fun encryptionIsKeptOnEveryTransport() {
        // operators that require SDES over UDP exist; the form warns, it does not refuse
        assertEquals(ready(minimal.copy(transport = Transport.UDP, encryption = Encryption.REQUIRED)).encryption, Encryption.REQUIRED)
    }

    @Test
    fun theOutboundProxyIsWhereEverythingGoes() {
        val account = ready(minimal.copy(outboundProxy = "sip:proxy.example.com", transport = Transport.TCP))
        assertEquals(account.outboundProxy, "proxy.example.com")
        assertEquals(account.connectTo, "proxy.example.com:5060")
        assertEquals(account.registrarUri, "sip:sip.example.com;transport=tcp")
    }

    @Test
    fun advancedFieldsAreCheckedAgainstTheirRanges() {
        val account = ready(minimal.copy(registerSeconds = "600", keepAliveSeconds = "30", authUser = "auth-100"))
        assertEquals(account.registerSeconds, 600)
        assertEquals(account.keepAliveMs, 30_000L)
        assertEquals(account.effectiveAuthUser, "auth-100")
        assertTrue(wrong(minimal.copy(registerSeconds = "30")).contains("60 to 3600"))
        assertTrue(wrong(minimal.copy(keepAliveSeconds = "300")).contains("10 to 120"))
        assertTrue(wrong(minimal.copy(outboundProxy = "proxy example")).contains("outbound proxy"))
    }

    @Test
    fun anAuthUserEqualToTheUsernameIsNotKept() {
        assertEquals(ready(minimal.copy(authUser = "100")).authUser, "")
    }

    @Test
    fun eachMissingFieldIsNamed() {
        assertTrue(wrong(minimal.copy(server = "")).contains("server"))
        assertTrue(wrong(minimal.copy(username = "")).contains("username"))
        assertTrue(wrong(minimal.copy(username = "100@sip.example.com")).contains("username"))
        assertTrue(wrong(minimal.copy(password = "")).contains("password"))
    }

    @Test
    fun iceNeedsStunAndStunGetsItsPort() {
        assertTrue(wrong(minimal.copy(ice = true)).contains("STUN"))
        val account = ready(minimal.copy(ice = true, stunServer = "stun:stun.example.com"))
        assertEquals(account.stunServer, "stun.example.com:3478")
    }

    @Test
    fun theFormOfAnAccountGivesItBack() {
        val account = ready(minimal.copy(server = "pbx.example.com:5080", transport = Transport.TLS, encryption = Encryption.PREFERRED, keypadTones = KeypadTones.SIP_INFO))
        assertEquals(ready(AccountDraft.of(account)), account)
    }
}
