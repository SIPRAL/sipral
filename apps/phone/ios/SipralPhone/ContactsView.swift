// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import Contacts
import SwiftUI
import UIKit

/// The phone's own contacts, read only, one row per number, with one
/// search over names, companies and numbers. A tap calls.
struct ContactsView: View {
    @EnvironmentObject private var phone: PhoneModel
    @EnvironmentObject private var book: ContactBook
    @State private var search = ""

    var body: some View {
        Group {
            switch book.access {
            case .unknown:
                Explanation(symbol: "person.crop.circle", title: "Your contacts",
                            text: "Sipral Phone can show the contacts on this iPhone so you can call them. It only reads them.") {
                    Button("Show my contacts") {
                        Task { await book.load(ask: true) }
                    }
                    .buttonStyle(.borderedProminent)
                }
            case .denied:
                Explanation(symbol: "person.crop.circle.badge.xmark", title: "No access to contacts",
                            text: "Allow Sipral Phone to read your contacts in Settings to call them from here.") {
                    Button("Open Settings") {
                        if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                    }
                    .buttonStyle(.bordered)
                }
            case .allowed:
                List {
                    if book.entries.isEmpty {
                        Text("No contacts with a phone number")
                            .foregroundColor(.secondary)
                    }
                    ForEach(book.matching(search)) { entry in
                        Button {
                            phone.dial(entry.number, name: entry.name)
                        } label: {
                            HStack(spacing: 12) {
                                Initials(text: entry.name)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(entry.name)
                                        .font(.body.weight(.semibold))
                                        .foregroundColor(.primary)
                                    Text([entry.label, entry.number].filter { !$0.isEmpty }.joined(separator: " · "))
                                        .font(.footnote)
                                        .foregroundColor(.secondary)
                                }
                                Spacer()
                                Image(systemName: "phone.fill")
                                    .foregroundColor(.green)
                                    .accessibilityHidden(true)
                            }
                        }
                        .accessibilityLabel("Call \(entry.name), \(entry.number)")
                    }
                }
                .listStyle(.plain)
                .searchable(text: $search, placement: .navigationBarDrawer(displayMode: .always), prompt: "Name, company or number")
            }
        }
        .task { await book.load(ask: false) }
    }
}

/// A screen with nothing to list yet: a symbol, a title, a sentence and
/// what to do.
struct Explanation<Actions: View>: View {
    let symbol: String
    let title: String
    let text: String
    @ViewBuilder let actions: () -> Actions

    var body: some View {
        VStack(spacing: 14) {
            Spacer()
            Image(systemName: symbol)
                .font(.system(size: 48))
                .foregroundColor(.secondary)
            Text(title)
                .font(.title3.bold())
            Text(text)
                .multilineTextAlignment(.center)
                .foregroundColor(.secondary)
                .padding(.horizontal, 32)
            actions()
                .padding(.top, 4)
            Spacer()
            Spacer()
        }
        .frame(maxWidth: .infinity)
    }
}

/// A name's first letters in a circle.
struct Initials: View {
    let text: String
    var size: CGFloat = 40

    private var letters: String {
        let words = text.split(separator: " ").filter { $0.first?.isLetter == true }
        let picked = words.count > 1 ? [words.first!, words.last!] : Array(words.prefix(1))
        return picked.compactMap { $0.first }.map { String($0).uppercased() }.joined()
    }

    var body: some View {
        Group {
            if letters.isEmpty {
                Image(systemName: "person.fill")
                    .font(.system(size: size * 0.45))
            } else {
                Text(letters)
                    .font(.system(size: size * 0.4, weight: .semibold, design: .rounded))
            }
        }
            .foregroundColor(.white)
            .frame(width: size, height: size)
            .background(Circle().fill(Color(.systemGray2)))
            .accessibilityHidden(true)
    }
}

struct ContactEntry: Identifiable, Hashable {
    let id: String
    let name: String
    let company: String
    let label: String
    let number: String
}

/// The phone's address book, read once access is given.
@MainActor
final class ContactBook: ObservableObject {
    enum Access {
        case unknown, allowed, denied
    }

    @Published private(set) var access = Access.unknown
    @Published private(set) var entries: [ContactEntry] = []
    private var loaded = false

    init() {
        access = Self.currentAccess()
    }

    private static func currentAccess() -> Access {
        let status = CNContactStore.authorizationStatus(for: .contacts)
        if status == .authorized { return .allowed }
        if #available(iOS 18.0, *), status == .limited { return .allowed }
        return status == .notDetermined ? .unknown : .denied
    }

    /// Reads the contacts; with `ask`, asks for access first if it was
    /// never asked.
    func load(ask: Bool) async {
        let store = CNContactStore()
        if CNContactStore.authorizationStatus(for: .contacts) == .notDetermined {
            guard ask else { return }
            _ = try? await store.requestAccess(for: .contacts)
        }
        access = Self.currentAccess()
        guard access == .allowed, !loaded || ask else { return }
        entries = await Task.detached { Self.read(store) }.value
        loaded = true
    }

    func matching(_ search: String) -> [ContactEntry] {
        let text = search.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return entries }
        let digits = Dialling.cleaned(text)
        return entries.filter { entry in
            entry.name.localizedCaseInsensitiveContains(text) || entry.company.localizedCaseInsensitiveContains(text)
                || (!digits.isEmpty && Dialling.cleaned(entry.number).contains(digits))
        }
    }

    /// The name saved for `number`, matched on its last nine digits so that
    /// `+40 721 234 567` and `0721234567` are one number.
    func name(for number: String) -> String? {
        let wanted = String(Dialling.cleaned(number).filter(\.isNumber).suffix(9))
        guard wanted.count >= 3 else { return nil }
        return entries.first { String(Dialling.cleaned($0.number).filter(\.isNumber).suffix(9)) == wanted }?.name
    }

    private nonisolated static func read(_ store: CNContactStore) -> [ContactEntry] {
        let keys = [CNContactGivenNameKey, CNContactFamilyNameKey, CNContactOrganizationNameKey, CNContactPhoneNumbersKey]
            as [CNKeyDescriptor]
        let request = CNContactFetchRequest(keysToFetch: keys)
        request.sortOrder = .userDefault
        var found: [ContactEntry] = []
        try? store.enumerateContacts(with: request) { contact, _ in
            let person = [contact.givenName, contact.familyName].filter { !$0.isEmpty }.joined(separator: " ")
            let name = person.isEmpty ? contact.organizationName : person
            for (index, phone) in contact.phoneNumbers.enumerated() {
                let label = phone.label.map { CNLabeledValue<CNPhoneNumber>.localizedString(forLabel: $0) } ?? ""
                found.append(ContactEntry(
                    id: "\(contact.identifier)-\(index)", name: name.isEmpty ? phone.value.stringValue : name,
                    company: contact.organizationName, label: label, number: phone.value.stringValue
                ))
            }
        }
        // a number kept twice on one contact (written two ways) shows once
        var seen = Set<String>()
        return found.filter { seen.insert($0.name + "|" + Dialling.cleaned($0.number)).inserted }
    }
}
