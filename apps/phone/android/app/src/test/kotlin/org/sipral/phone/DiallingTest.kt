// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// What the keypad and the address book hand the stack, what the screens
// show of an address, and the numbers kept for the phone's own dialler.

package org.sipral.phone

import java.net.InetAddress
import java.net.UnknownHostException
import org.testng.Assert.assertEquals
import org.testng.Assert.assertFalse
import org.testng.Assert.assertNull
import org.testng.Assert.assertThrows
import org.testng.Assert.assertTrue
import org.testng.annotations.Test

class DiallingTest {
    @Test
    fun aNumberIsAUserAtTheAccountsDomainWithoutItsSeparators() {
        assertEquals(dialTarget("*43", "sip:100@pbx.example.com"), "sip:*43@pbx.example.com")
        assertEquals(dialTarget("+40 (721) 000-000", "sip:100@pbx.example.com"), "sip:+40721000000@pbx.example.com")
        assertEquals(dialTarget("bob", "sip:100@192.0.2.10:5080"), "sip:bob@192.0.2.10:5080")
    }

    @Test
    fun aUriIsDialledAsTyped() {
        assertEquals(dialTarget("sip:bob@example.org", "sip:100@pbx.example.com"), "sip:bob@example.org")
        assertEquals(dialTarget("tel:+15550100", "sip:100@pbx.example.com"), "tel:+15550100")
        assertEquals(dialTarget("bob@example.org", "sip:100@pbx.example.com"), "sip:bob@example.org")
    }

    @Test
    fun emergencyNumbersGoToThePhonesDialler() {
        assertTrue(isEmergency("112"))
        assertTrue(isEmergency(" 911 "))
        assertFalse(isEmergency("1120"))
        assertFalse(isEmergency("100"))
    }

    @Test
    fun anAddressIsShownByItsUser() {
        assertEquals(shownNumber("sip:100@pbx.example.com;transport=tcp"), "100")
        assertEquals(shownNumber("<sips:+40721000000@example.org>"), "+40721000000")
        assertEquals(shownNumber("tel:+15550100"), "+15550100")
        assertEquals(shownNumber("sip:pbx.example.com"), "pbx.example.com")
    }

    @Test
    fun theCallerOfAnInviteIsItsDisplayNameOrNumber() {
        val named = "INVITE sip:100@pbx SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1\r\nFrom: \"Ana Pop\" <sip:200@pbx>;tag=1\r\n\r\nv=0"
        assertEquals(callerOfInvite(named), "Ana Pop")
        val bare = "INVITE sip:100@pbx SIP/2.0\r\nf: <sip:200@pbx>;tag=1\r\n\r\n"
        assertEquals(callerOfInvite(bare), "200")
        val spec = "INVITE sip:100@pbx SIP/2.0\r\nFrom: sip:300@pbx;tag=1\r\n\r\n"
        assertEquals(callerOfInvite(spec), "300")
        assertNull(callerOfInvite("INVITE sip:100@pbx SIP/2.0\r\nTo: <sip:100@pbx>\r\n\r\n"))
    }

    @Test
    fun theFromOfAnInviteKeepsTheNameApartFromTheNumberToCallBack() {
        val named = "INVITE sip:100@pbx SIP/2.0\r\nFrom: \"Ana Pop\" <sip:201@pbx>;tag=1\r\n\r\n"
        assertEquals(fromOfInvite(named), "Ana Pop" to "201")
        val bare = "INVITE sip:100@pbx SIP/2.0\r\nf: <sip:200@pbx>;tag=1\r\n\r\n"
        assertEquals(fromOfInvite(bare), null to "200")
        assertNull(fromOfInvite("INVITE sip:100@pbx SIP/2.0\r\nTo: <sip:100@pbx>\r\n\r\n"))
    }

    @Test
    fun aServerIsLookedUpToAnAddressIPv4First() {
        val v4 = InetAddress.getByAddress("pbx.example.com", byteArrayOf(192.toByte(), 0, 2, 10))
        val v6 = InetAddress.getByAddress("pbx.example.com", ByteArray(16).also { it[0] = 0x20; it[1] = 0x01; it[15] = 1 })
        assertEquals(addressOf("pbx.example.com:5060") { arrayOf(v6, v4) }, "192.0.2.10:5060")
        assertEquals(addressOf("pbx.example.com:5061") { arrayOf(v6) }, "[2001:0:0:0:0:0:0:1]:5061")
        assertEquals(addressOf("192.0.2.10:5060"), "192.0.2.10:5060")
        assertThrows(IllegalArgumentException::class.java) { addressOf("pbx.example.com") { arrayOf(v4) } }
        assertThrows(UnknownHostException::class.java) { addressOf("nowhere.invalid:5060") { emptyArray() } }
    }
}
