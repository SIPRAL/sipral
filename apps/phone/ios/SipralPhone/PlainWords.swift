// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import Foundation
import Sipral

/// Numbers as people type and paste them.
enum Dialling {
    /// Numbers that go to the phone's own dialler, never over SIP: a SIP
    /// account is no place for an emergency call.
    static let emergency: Set<String> = ["112", "911", "999", "000"]

    /// Digits, `+`, `*` and `#` only: what is left of a pasted
    /// `+40 (21) 123-45.67`. A SIP address keeps its letters, and so does a
    /// user name alone, as Recents keeps `alice` for `sip:alice@pbx`.
    static func cleaned(_ typed: String) -> String {
        let trimmed = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        if trimmed.contains("@") || lower.hasPrefix("sip:") || lower.hasPrefix("sips:") {
            return trimmed
        }
        if isUserName(trimmed) {
            return trimmed
        }
        return String(trimmed.filter { $0.isASCII && ($0.isNumber || "+*#".contains($0)) })
    }

    /// A SIP user written alone: letters among digits and `._~-`, nothing
    /// else, so a pasted number with brackets and spaces is still a number.
    private static func isUserName(_ text: String) -> Bool {
        !text.isEmpty
            && text.contains { $0.isASCII && $0.isLetter }
            && text.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || "._~-".contains($0)) }
    }

    static func isEmergency(_ typed: String) -> Bool {
        emergency.contains(cleaned(typed))
    }

    /// The user part of a SIP or tel URI, what a person would dial back:
    /// `sip:152@pbx.example.com;transport=tcp` is `152`.
    static func user(of uri: String) -> String {
        var text = uri.trimmingCharacters(in: .whitespaces)
        if text.hasPrefix("<"), text.hasSuffix(">") { text = String(text.dropFirst().dropLast()) }
        for scheme in ["sips:", "sip:", "tel:"] where text.lowercased().hasPrefix(scheme) {
            text = String(text.dropFirst(scheme.count))
            break
        }
        if let at = text.firstIndex(of: "@") {
            text = String(text[..<at])
        }
        if let semicolon = text.firstIndex(of: ";") {
            text = String(text[..<semicolon])
        }
        return text.removingPercentEncoding ?? text
    }

    /// `0:07`, `12:34`, `1:02:03`.
    static func duration(_ seconds: Int) -> String {
        let s = max(0, seconds)
        if s >= 3600 {
            return String(format: "%d:%02d:%02d", s / 3600, (s % 3600) / 60, s % 60)
        }
        return String(format: "%d:%02d", s / 60, s % 60)
    }
}

/// What the stack reports, said for a person: no codes unless they help
/// the person tell their provider what happened.
enum PlainWords {
    /// Why the account is not registered; `nil` while it is.
    /// `failure` is `SipralRegistrationFailure`'s raw value, `status` the
    /// last SIP answer, `answered` whether the server answered at all.
    static func registrationProblem(registered: Bool, failure: UInt32, status: UInt32, answered: Bool) -> String? {
        guard !registered else { return nil }
        let code = Int(status)
        if failure == SipralRegistrationFailure.badCredentials.rawValue || code == 401 || code == 403 || code == 407 {
            return "The server refused the username or password."
        }
        if failure == SipralRegistrationFailure.redirected.rawValue || (300..<400).contains(code) {
            return "The provider sends this account to another server (SIP \(code)). Ask them for the right server name."
        }
        if failure == SipralRegistrationFailure.unreachableContact.rawValue {
            return "This phone has no network address the server can reach. Check the connection."
        }
        if !answered || failure == SipralRegistrationFailure.unreachable.rawValue || code == 0 || code == 408 || code >= 500 {
            return "The server does not answer or was not found. Check the server name, the port and the transport."
        }
        return "The server refused the account (SIP \(code)). It may need another transport or port, under Advanced."
    }

    /// Why a call this phone placed did not happen, from the final SIP
    /// answer; `nil` when it was answered or given up here.
    static func callFailure(status: UInt32, reason: SipralCallEndReason?) -> String? {
        switch status {
        case 0:
            switch reason {
            case .unreachable?: return "The server did not answer. Check the connection."
            case .expired?: return "The call was lost: the other side stopped answering."
            default: return nil
            }
        case 200..<300, 487: return nil
        case 401, 407: return "The server refused the username or password for this call."
        case 403: return "The server does not allow this call."
        case 404, 604: return "This number does not exist."
        case 408, 480: return "Nobody answered, or the number is not available right now."
        case 484: return "The number is incomplete."
        case 486, 600: return "Busy."
        case 488, 606: return "The other side cannot take this call: no common audio or encryption."
        case 503: return "The service is unavailable right now. Try again in a moment."
        case 603: return "The call was declined."
        default: return "The call did not go through (SIP \(status))."
        }
    }

    /// How a blind transfer ended, from the final answer to the REFER and
    /// its NOTIFYs.
    static func transferOutcome(status: UInt32) -> String {
        switch status {
        case 200..<300: return "Transferred."
        case 403, 405, 501: return "This server does not allow transfers."
        case 404, 604: return "Transfer failed: that number does not exist."
        case 486, 600: return "Transfer failed: the number is busy."
        default: return "The transfer did not go through (SIP \(status)). The call is still yours."
        }
    }

    static func link(_ link: SipralLink) -> String {
        switch link {
        case .down: return "No network"
        case .wired: return "Wired"
        case .wifi: return "Wi-Fi"
        case .cellular: return "Cellular"
        case .tunnel: return "VPN"
        }
    }

    /// The stack's 0 to 100 score for the call, in a word.
    static func quality(score: Float, suffering: Bool) -> String {
        if suffering || score < 50 { return "Poor" }
        if score < 80 { return "Fair" }
        return "Good"
    }
}
