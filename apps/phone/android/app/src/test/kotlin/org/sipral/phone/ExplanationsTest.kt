// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// What a person reads when the account does not register or a call does
// not connect: words to act on, the SIP code only beside them.

package org.sipral.phone

import java.net.UnknownHostException
import org.testng.Assert.assertEquals
import org.testng.Assert.assertNull
import org.testng.Assert.assertTrue
import org.testng.annotations.Test

class ExplanationsTest {
    @Test
    fun aRefusedPasswordIsSaidSo() {
        for (code in listOf(401, 403, 407)) {
            assertEquals(registrationProblem(code), "The server refused the username or password.")
        }
    }

    @Test
    fun noAnswerAndServerErrorsPointAtTheServerName() {
        for (code in listOf(0, 408, 500, 503)) {
            assertTrue(registrationProblem(code).startsWith("The server does not answer"), "$code")
        }
    }

    @Test
    fun aRedirectAndAnUnknownRefusalCarryTheirCode() {
        assertTrue(registrationProblem(302).contains("SIP 302"))
        assertTrue(registrationProblem(488).contains("SIP 488"))
        assertTrue(registrationProblem(404).contains("username"))
    }

    @Test
    fun startingFailuresAreSaidInWords() {
        assertTrue(startProblem(UnknownHostException("pbx.invalid")).contains("not found"))
        assertEquals(startProblem(IllegalStateException("no network with an IPv4 address")), "No internet connection.")
    }

    @Test
    fun aCallThatDidNotConnectSaysWhy() {
        assertEquals(callEndText(486), "Busy")
        assertEquals(callEndText(600), "Busy")
        assertEquals(callEndText(404), "Number not found")
        assertEquals(callEndText(480), "Not available right now")
        assertEquals(callEndText(603), "Declined")
        assertTrue(callEndText(503)!!.contains("SIP 503"))
        assertTrue(callEndText(415)!!.contains("SIP 415"))
    }

    @Test
    fun anAnswerThatFailedSaysWhatToChange() {
        assertTrue(answerFailedText(488, encryptionRequired = true).contains("When the other side can"))
        assertTrue(answerFailedText(488, encryptionRequired = false).contains("no audio"))
        assertTrue(answerFailedText(500, encryptionRequired = false).contains("SIP 500"))
        assertTrue(answerFailedText(0, encryptionRequired = true).contains("ended before"))
    }

    @Test
    fun anAnsweredOrCancelledCallSaysNothing() {
        assertNull(callEndText(0))
        assertNull(callEndText(200))
        assertNull(callEndText(487))
    }
}
