// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral

import Contacts
import ContactsUI
import SwiftUI
import UIKit

/// Recents: a tap opens the call's details, where Call is; a swipe or a
/// long press deletes.
struct RecentsView: View {
    @EnvironmentObject private var phone: PhoneModel
    @EnvironmentObject private var book: ContactBook
    @State private var confirmingClear = false

    var body: some View {
        RecentsList(history: phone.history, book: book, confirmingClear: $confirmingClear)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    if !phone.history.records.isEmpty {
                        Button("Clear") { confirmingClear = true }
                    }
                }
            }
    }
}

private struct RecentsList: View {
    @EnvironmentObject private var phone: PhoneModel
    @ObservedObject var history: CallHistory
    @ObservedObject var book: ContactBook
    @Binding var confirmingClear: Bool

    var body: some View {
        Group {
            if history.records.isEmpty {
                Explanation(symbol: "clock", title: "No calls yet",
                            text: "Calls made and received with Sipral Phone show here.") {
                    EmptyView()
                }
            } else {
                List {
                    ForEach(history.records) { record in
                        NavigationLink {
                            CallDetailView(record: record, knownName: book.name(for: record.number))
                        } label: {
                            row(record)
                        }
                        .contextMenu {
                            Button {
                                phone.dial(record.number, name: record.name)
                            } label: {
                                Label("Call", systemImage: "phone")
                            }
                            Button {
                                UIPasteboard.general.string = record.number
                            } label: {
                                Label("Copy number", systemImage: "doc.on.doc")
                            }
                            Button(role: .destructive) {
                                history.delete(record.id)
                            } label: {
                                Label("Delete", systemImage: "trash")
                            }
                        }
                    }
                    .onDelete { offsets in
                        let ids = offsets.map { history.records[$0].id }
                        ids.forEach(history.delete)
                    }
                }
                .listStyle(.plain)
            }
        }
        .confirmationDialog("Clear all recent calls?", isPresented: $confirmingClear, titleVisibility: .visible) {
            Button("Clear Recents", role: .destructive) { history.deleteAll() }
        }
    }

    private func row(_ record: CallRecord) -> some View {
        HStack(spacing: 12) {
            Image(systemName: record.symbol)
                .foregroundColor(record.isMissed ? .red : .secondary)
                .frame(width: 22)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(book.name(for: record.number) ?? record.title)
                    .font(.body.weight(.semibold))
                    .foregroundColor(record.isMissed ? .red : .primary)
                    .lineLimit(1)
                Text(record.summary)
                    .font(.footnote)
                    .foregroundColor(.secondary)
                    .lineLimit(1)
            }
            Spacer()
            Text(Self.when(record.startedAt))
                .font(.footnote)
                .foregroundColor(.secondary)
        }
        .accessibilityElement(children: .combine)
    }

    /// The time today, "Yesterday", the weekday this week, else the date.
    static func when(_ date: Date) -> String {
        let calendar = Calendar.current
        if calendar.isDateInToday(date) { return date.formatted(date: .omitted, time: .shortened) }
        if calendar.isDateInYesterday(date) { return "Yesterday" }
        if let days = calendar.dateComponents([.day], from: date, to: Date()).day, days < 7 {
            return date.formatted(.dateTime.weekday(.wide))
        }
        return date.formatted(date: .numeric, time: .omitted)
    }
}

/// One call: who, when, how it went; Call, Copy, Save contact.
struct CallDetailView: View {
    @EnvironmentObject private var phone: PhoneModel
    let record: CallRecord
    let knownName: String?
    @State private var saving = false
    @State private var copied = false

    var body: some View {
        List {
            Section {
                VStack(spacing: 8) {
                    Initials(text: knownName ?? record.name ?? "", size: 72)
                    Text(knownName ?? record.title)
                        .font(.title2.bold())
                        .multilineTextAlignment(.center)
                    if knownName != nil || record.name != nil {
                        Text(record.number)
                            .foregroundColor(.secondary)
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                HStack(spacing: 12) {
                    tile("Call", "phone.fill", tint: .green) { phone.dial(record.number, name: knownName ?? record.name) }
                    tile(copied ? "Copied" : "Copy", copied ? "checkmark" : "doc.on.doc", tint: .accentColor) {
                        UIPasteboard.general.string = record.number
                        copied = true
                    }
                    tile("Save", "person.crop.circle.badge.plus", tint: .accentColor) { saving = true }
                        .disabled(knownName != nil)
                }
            }
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
            Section {
                ValueRow(title: record.incoming ? "Incoming" : "Outgoing",
                         value: record.startedAt.formatted(date: .abbreviated, time: .shortened))
                if record.outcome == .answered {
                    ValueRow(title: "Duration", value: Dialling.duration(record.seconds))
                } else {
                    ValueRow(title: "Outcome", value: record.summary)
                }
                if let transferredTo = record.transferredTo {
                    ValueRow(title: "Transferred to", value: transferredTo)
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $saving) {
            NewContactSheet(number: record.number, name: record.name)
        }
    }

    private func tile(_ title: String, _ symbol: String, tint: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(spacing: 6) {
                Image(systemName: symbol)
                    .font(.title3)
                    .frame(height: 26)
                Text(title)
                    .font(.caption.weight(.medium))
                    .lineLimit(1)
            }
            .foregroundColor(tint == .green ? .white : tint)
            .frame(maxWidth: .infinity, minHeight: 60)
            .background(RoundedRectangle(cornerRadius: 12).fill(tint == .green ? Color.green : Color(.secondarySystemGroupedBackground)))
        }
        .buttonStyle(.plain)
    }
}

/// A title and its value on one line.
struct ValueRow: View {
    let title: String
    let value: String

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title)
            Spacer(minLength: 12)
            Text(value)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }
}

/// The system's new-contact screen with the number filled in; the
/// application itself never writes to the address book.
struct NewContactSheet: UIViewControllerRepresentable {
    let number: String
    let name: String?
    @Environment(\.dismiss) private var dismiss

    func makeUIViewController(context: Context) -> UINavigationController {
        let contact = CNMutableContact()
        contact.phoneNumbers = [CNLabeledValue(label: CNLabelPhoneNumberMain, value: CNPhoneNumber(stringValue: number))]
        if let name, !name.isEmpty {
            contact.givenName = name
        }
        let screen = CNContactViewController(forNewContact: contact)
        screen.contactStore = CNContactStore()
        screen.delegate = context.coordinator
        return UINavigationController(rootViewController: screen)
    }

    func updateUIViewController(_ controller: UINavigationController, context: Context) {}

    func makeCoordinator() -> Coordinator {
        Coordinator(done: { dismiss() })
    }

    final class Coordinator: NSObject, CNContactViewControllerDelegate {
        let done: () -> Void

        init(done: @escaping () -> Void) {
            self.done = done
        }

        func contactViewController(_ viewController: CNContactViewController, didCompleteWith contact: CNContact?) {
            done()
        }
    }
}
