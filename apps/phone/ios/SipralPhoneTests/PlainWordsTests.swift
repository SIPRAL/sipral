// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import Sipral
import XCTest
@testable import SipralPhone

/// What the person reads when something goes wrong, and the numbers as
/// they are typed and shown.
final class PlainWordsTests: XCTestCase {
    func testRegistrationProblemsAreSaidForAPerson() {
        XCTAssertNil(PlainWords.registrationProblem(registered: true, failure: 0, status: 200, answered: true))
        let password = "The server refused the username or password."
        XCTAssertEqual(PlainWords.registrationProblem(
            registered: false, failure: SipralRegistrationFailure.badCredentials.rawValue, status: 0, answered: true), password)
        XCTAssertEqual(PlainWords.registrationProblem(registered: false, failure: 0, status: 403, answered: true), password)
        XCTAssertEqual(PlainWords.registrationProblem(registered: false, failure: 0, status: 407, answered: true), password)
        let silent = "The server does not answer or was not found. Check the server name, the port and the transport."
        XCTAssertEqual(PlainWords.registrationProblem(registered: false, failure: 0, status: 0, answered: false), silent)
        XCTAssertEqual(PlainWords.registrationProblem(registered: false, failure: 0, status: 408, answered: true), silent)
        XCTAssertEqual(PlainWords.registrationProblem(registered: false, failure: 0, status: 503, answered: true), silent)
        XCTAssertEqual(PlainWords.registrationProblem(
            registered: false, failure: SipralRegistrationFailure.unreachable.rawValue, status: 0, answered: true), silent)
        XCTAssertEqual(PlainWords.registrationProblem(registered: false, failure: 0, status: 302, answered: true),
                       "The provider sends this account to another server (SIP 302). Ask them for the right server name.")
        XCTAssertEqual(PlainWords.registrationProblem(registered: false, failure: 0, status: 488, answered: true),
                       "The server refused the account (SIP 488). It may need another transport or port, under Advanced.")
    }

    func testCallFailuresAreSaidForAPerson() {
        XCTAssertEqual(PlainWords.callFailure(status: 486, reason: .refused), "Busy.")
        XCTAssertEqual(PlainWords.callFailure(status: 600, reason: .refused), "Busy.")
        XCTAssertEqual(PlainWords.callFailure(status: 404, reason: .refused), "This number does not exist.")
        XCTAssertEqual(PlainWords.callFailure(status: 484, reason: .refused), "The number is incomplete.")
        XCTAssertEqual(PlainWords.callFailure(status: 603, reason: .refused), "The call was declined.")
        XCTAssertEqual(PlainWords.callFailure(status: 488, reason: .refused),
                       "The other side cannot take this call: no common audio or encryption.")
        XCTAssertEqual(PlainWords.callFailure(status: 407, reason: .refused),
                       "The server refused the username or password for this call.")
        XCTAssertEqual(PlainWords.callFailure(status: 499, reason: .refused), "The call did not go through (SIP 499).")
        XCTAssertEqual(PlainWords.callFailure(status: 0, reason: .unreachable), "The server did not answer. Check the connection.")
        XCTAssertNil(PlainWords.callFailure(status: 487, reason: .cancelled), "a call given up here is no failure")
        XCTAssertNil(PlainWords.callFailure(status: 200, reason: .remoteHangup))
        XCTAssertNil(PlainWords.callFailure(status: 0, reason: .localHangup))
    }

    func testTransferOutcomes() {
        XCTAssertEqual(PlainWords.transferOutcome(status: 200), "Transferred.")
        XCTAssertEqual(PlainWords.transferOutcome(status: 202), "Transferred.")
        XCTAssertEqual(PlainWords.transferOutcome(status: 405), "This server does not allow transfers.")
        XCTAssertEqual(PlainWords.transferOutcome(status: 486), "Transfer failed: the number is busy.")
        XCTAssertEqual(PlainWords.transferOutcome(status: 408),
                       "The transfer did not go through (SIP 408). The call is still yours.")
    }

    func testCallQualityAndNetworkInWords() {
        XCTAssertEqual(PlainWords.quality(score: 95, suffering: false), "Good")
        XCTAssertEqual(PlainWords.quality(score: 70, suffering: false), "Fair")
        XCTAssertEqual(PlainWords.quality(score: 30, suffering: false), "Poor")
        XCTAssertEqual(PlainWords.quality(score: 95, suffering: true), "Poor")
        XCTAssertEqual(PlainWords.link(.wifi), "Wi-Fi")
        XCTAssertEqual(PlainWords.link(.cellular), "Cellular")
        XCTAssertEqual(PlainWords.link(.down), "No network")
    }

    func testNumbersAreCleanedAndEmergencyNumbersKnown() {
        XCTAssertEqual(Dialling.cleaned(" +40 (21) 123-45.67 "), "+40211234567")
        XCTAssertEqual(Dialling.cleaned("*97#"), "*97#")
        XCTAssertEqual(Dialling.cleaned("bob@example.org"), "bob@example.org")
        XCTAssertEqual(Dialling.cleaned("sip:bob@example.org"), "sip:bob@example.org")
        // a user name from Recents is dialled back as it is
        XCTAssertEqual(Dialling.cleaned("alice"), "alice")
        XCTAssertEqual(Dialling.cleaned("john.doe"), "john.doe")
        XCTAssertTrue(Dialling.isEmergency("112"))
        XCTAssertTrue(Dialling.isEmergency("000"), "the same list as Android's")
        XCTAssertTrue(Dialling.isEmergency(" 9 1 1 "))
        XCTAssertFalse(Dialling.isEmergency("1120"))
        XCTAssertFalse(Dialling.isEmergency("101"), "a common extension is no emergency number")
    }

    func testTheUserPartIsWhatIsDialledBack() {
        XCTAssertEqual(Dialling.user(of: "sip:152@pbx.example.com;transport=tcp"), "152")
        XCTAssertEqual(Dialling.user(of: "<sips:alice@example.org>"), "alice")
        XCTAssertEqual(Dialling.user(of: "tel:+40211234567"), "+40211234567")
        XCTAssertEqual(Dialling.user(of: "sip:%2B4021@example.org"), "+4021")
    }

    func testDurations() {
        XCTAssertEqual(Dialling.duration(7), "0:07")
        XCTAssertEqual(Dialling.duration(754), "12:34")
        XCTAssertEqual(Dialling.duration(3723), "1:02:03")
        XCTAssertEqual(Dialling.duration(-3), "0:00")
    }
}
