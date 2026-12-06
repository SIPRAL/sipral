// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The tabs: Keypad, Recents, Contacts, with the account's state on top and
// Settings beside it.

package org.sipral.phone

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.ContactsContract
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private enum class Tab(val label: String, val glyph: ImageVector) {
    KEYPAD("Keypad", Glyphs.keypad),
    RECENTS("Recents", Glyphs.clock),
    CONTACTS("Contacts", Glyphs.person),
}

/** The tabs, or a page opened from them: Settings and its pages, a call's
 * details. Back leaves a page for the one it came from. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Home(phone: Phone) {
    var tab by rememberSaveable { mutableStateOf(Tab.KEYPAD) }
    var page by rememberSaveable { mutableStateOf("") }
    if (page.isNotEmpty()) {
        val up = if (page.startsWith(SETTINGS_PAGE) && page != SETTINGS_PAGE) SETTINGS_PAGE else ""
        BackHandler { page = up }
        when {
            page.startsWith(CALL_PAGE) -> phone.recents.firstOrNull { it.id == page.removePrefix(CALL_PAGE) }
                ?.let { RecentDetails(phone, it) { page = "" } } ?: run { page = "" }
            else -> SettingsPages(phone, page, open = { page = it }) { page = up }
        }
        return
    }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { AccountTitle(phone) },
                actions = {
                    phone.mailbox?.takeIf { it.waiting }?.let { box ->
                        IconButton(onClick = {
                            if (phone.settings.voicemail.isNotBlank()) phone.callVoicemail() else page = VOICEMAIL_PAGE
                        }) {
                            BadgedBox(badge = { if (box.newMessages > 0) Badge { Text("${box.newMessages}") } }) {
                                Icon(Glyphs.voicemail, contentDescription = "Voicemail: ${box.newMessages} new")
                            }
                        }
                    }
                    IconButton(onClick = { page = SETTINGS_PAGE }) { Icon(Glyphs.settings, contentDescription = "Settings") }
                },
            )
        },
        bottomBar = {
            NavigationBar {
                Tab.entries.forEach { each ->
                    NavigationBarItem(
                        selected = tab == each,
                        onClick = { tab = each },
                        icon = { Icon(each.glyph, contentDescription = null) },
                        label = { Text(each.label, maxLines = 1) },
                    )
                }
            }
        },
    ) { inner ->
        // why a call did not start is said on the keypad, wherever it was started from
        LaunchedEffect(phone.callError) {
            if (phone.callError != null) tab = Tab.KEYPAD
        }
        Box(Modifier.padding(inner).fillMaxSize()) {
            when (tab) {
                Tab.KEYPAD -> Keypad(phone)
                Tab.RECENTS -> Recents(phone) { page = CALL_PAGE + it }
                Tab.CONTACTS -> Contacts(phone)
            }
        }
    }
}

/** The dot and `user@server`; under it, while it is not registered, why. */
@Composable
private fun AccountTitle(phone: Phone) {
    Column {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(10.dp).clip(CircleShape).background(dotColour(phone.registration)))
            Spacer(Modifier.width(8.dp))
            Text(
                phone.account?.shortName.orEmpty(),
                style = MaterialTheme.typography.titleMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        val under = when (phone.registration) {
            Registration.REGISTERED -> null
            Registration.CONNECTING -> "Connecting..."
            Registration.FAILED -> phone.problem ?: "Not registered"
            Registration.OFFLINE -> "Not registered"
        }
        under?.let {
            Text(
                it,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

/** The keypad. Hold 0 for +. An emergency number goes to the phone's own
 * dialler. */
@Composable
private fun Keypad(phone: Phone) {
    var typed by rememberSaveable { mutableStateOf("") }
    Column(Modifier.fillMaxSize().padding(horizontal = 24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Spacer(Modifier.weight(1f))
        Text(typed.ifEmpty { " " }, fontSize = 34.sp, maxLines = 1, overflow = TextOverflow.StartEllipsis)
        phone.callError?.let {
            Text(
                it,
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(top = 6.dp),
            )
        }
        Spacer(Modifier.height(16.dp))
        DigitPad(onDigit = { typed += it; phone.callError = null }, onPlus = { typed += "+" })
        Spacer(Modifier.height(20.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly, verticalAlignment = Alignment.CenterVertically) {
            Spacer(Modifier.size(72.dp))
            RoundAction(Glyphs.phone, "Call", Brand.callGreen, enabled = typed.isNotEmpty()) { phone.dial(typed) }
            Box(Modifier.size(72.dp), contentAlignment = Alignment.Center) {
                if (typed.isNotEmpty()) {
                    Box(
                        Modifier.size(56.dp).clip(CircleShape).combinedClickableCompat(
                            onClick = { typed = typed.dropLast(1) },
                            onLongClick = { typed = "" },
                        ),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Glyphs.backspace, contentDescription = "Delete")
                    }
                }
            }
        }
        Spacer(Modifier.weight(1f))
    }
}

/** A tap and a long press on one element. */
@OptIn(ExperimentalFoundationApi::class)
private fun Modifier.combinedClickableCompat(onClick: () -> Unit, onLongClick: () -> Unit): Modifier =
    combinedClickable(onClick = onClick, onLongClick = onLongClick)

/** Twelve round keys; a long press on 0 is +. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun DigitPad(onDigit: (String) -> Unit, onPlus: (() -> Unit)? = null, keySize: Int = 72) {
    val rows = listOf(
        listOf("1" to "", "2" to "ABC", "3" to "DEF"),
        listOf("4" to "GHI", "5" to "JKL", "6" to "MNO"),
        listOf("7" to "PQRS", "8" to "TUV", "9" to "WXYZ"),
        listOf("*" to "", "0" to "+", "#" to ""),
    )
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        rows.forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(22.dp)) {
                row.forEach { (key, letters) ->
                    Column(
                        Modifier.size(keySize.dp).clip(CircleShape).background(MaterialTheme.colorScheme.surfaceContainerHigh)
                            .combinedClickable(
                                onClickLabel = key,
                                onClick = { onDigit(key) },
                                onLongClick = { if (key == "0" && onPlus != null) onPlus() else onDigit(key) },
                            ),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center,
                    ) {
                        Text(key, fontSize = (keySize * 0.39f).sp)
                        if (letters.isNotEmpty()) {
                            Text(letters, fontSize = 10.sp, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }
    }
}

/** Recents: a tap opens the call's details, where it can be called back; a
 * long press offers the rest. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun Recents(phone: Phone, details: (String) -> Unit) {
    val context = LocalContext.current
    val records = phone.recents
    if (records.isEmpty()) {
        Empty("No calls yet", "Calls made and received on this phone show here.")
        return
    }
    LazyColumn(Modifier.fillMaxSize()) {
        items(records, key = { it.id }) { record ->
            var menu by remember { mutableStateOf(false) }
            Box {
                Row(
                    Modifier.fillMaxWidth()
                        .combinedClickable(onClick = { details(record.id) }, onLongClick = { menu = true })
                        .padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        when {
                            record.isMissed -> Glyphs.missed
                            record.incoming -> Glyphs.incoming
                            else -> Glyphs.outgoing
                        },
                        contentDescription = when {
                            record.isMissed -> "Missed"
                            record.incoming -> "Incoming"
                            else -> "Outgoing"
                        },
                        tint = if (record.isMissed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            record.title,
                            style = MaterialTheme.typography.bodyLarge,
                            color = if (record.isMissed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            "${record.summary} · ${whenText(record.startedAt)}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    IconButton(onClick = { phone.dial(record.number, record.name) }) {
                        Icon(Glyphs.phone, contentDescription = "Call ${record.title}", tint = Brand.callGreen, modifier = Modifier.size(20.dp))
                    }
                }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(text = { Text("Call") }, onClick = { menu = false; phone.dial(record.number, record.name) })
                    DropdownMenuItem(text = { Text("Copy number") }, onClick = { menu = false; copy(context, record.number) })
                    DropdownMenuItem(text = { Text("Save as contact") }, onClick = { menu = false; saveContact(context, record) })
                    DropdownMenuItem(text = { Text("Delete") }, onClick = { menu = false; phone.deleteRecent(record.id) })
                }
            }
        }
    }
}

/** One call: who, when, how it went; Call, Copy, Save contact, Delete. */
@Composable
private fun RecentDetails(phone: Phone, record: CallRecord, close: () -> Unit) {
    val context = LocalContext.current
    Page("", close) {
        Column(
            Modifier.fillMaxWidth().padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Initials(record.title, size = 72)
            Text(record.title, style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center)
            if (record.name != null) Text(record.number, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                "${if (record.incoming) "Incoming" else "Outgoing"} · ${whenText(record.startedAt)} · ${record.summary}",
                style = MaterialTheme.typography.bodyMedium,
                color = if (record.isMissed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            DetailTile("Call", Glyphs.phone, Modifier.weight(1f), accent = true) { close(); phone.dial(record.number, record.name) }
            DetailTile("Copy", Glyphs.copy, Modifier.weight(1f)) { copy(context, record.number) }
            DetailTile("Save", Glyphs.addPerson, Modifier.weight(1f)) { saveContact(context, record) }
        }
        Spacer(Modifier.height(16.dp))
        Entry("Delete from Recents", color = MaterialTheme.colorScheme.error) { phone.deleteRecent(record.id); close() }
    }
}

/** A square action under a call's details. */
@Composable
private fun DetailTile(label: String, glyph: ImageVector, modifier: Modifier, accent: Boolean = false, onClick: () -> Unit) {
    Column(
        modifier.clip(androidx.compose.foundation.shape.RoundedCornerShape(14.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerHigh).clickable(onClick = onClick).padding(vertical = 14.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Icon(glyph, contentDescription = null, tint = if (accent) Brand.callGreen else MaterialTheme.colorScheme.onSurface)
        Text(label, style = MaterialTheme.typography.labelLarge, maxLines = 1)
    }
}

fun copy(context: Context, text: String) {
    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("number", text))
}

/** The system's own new-contact screen, filled in: this application keeps
 * no contacts of its own. */
private fun saveContact(context: Context, record: CallRecord) {
    val intent = Intent(ContactsContract.Intents.Insert.ACTION).setType(ContactsContract.RawContacts.CONTENT_TYPE)
        .putExtra(ContactsContract.Intents.Insert.PHONE, record.number)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    record.name?.let { intent.putExtra(ContactsContract.Intents.Insert.NAME, it) }
    try {
        context.startActivity(intent)
    } catch (_: android.content.ActivityNotFoundException) {
        copy(context, record.number)
    }
}

/** One number of one contact in the phone's address book. */
data class PhoneContact(val key: String, val name: String, val label: String, val number: String) {
    fun matches(search: String): Boolean {
        val text = search.trim()
        if (text.isEmpty()) return true
        val digits = cleaned(text)
        return name.contains(text, ignoreCase = true) || (digits.isNotEmpty() && cleaned(number).contains(digits))
    }
}

/**
 * Contacts: the phone's own address book, read only, with a search; a tap
 * calls. The permission is asked when the tab is first opened, and only
 * then.
 */
@Composable
private fun Contacts(phone: Phone) {
    val context = LocalContext.current
    var allowed by remember { mutableStateOf(context.checkSelfPermission(Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED) }
    var asked by rememberSaveable { mutableStateOf(false) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { allowed = it; asked = true }
    var entries by remember { mutableStateOf<List<PhoneContact>>(emptyList()) }
    var search by rememberSaveable { mutableStateOf("") }
    LaunchedEffect(Unit) {
        if (!allowed && !asked) ask.launch(Manifest.permission.READ_CONTACTS)
    }
    LaunchedEffect(allowed) { if (allowed) entries = withContext(Dispatchers.IO) { readContacts(context) } }
    if (!allowed) {
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(32.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Your contacts", style = MaterialTheme.typography.titleMedium)
            Text(
                "Sipral Phone reads the phone's address book to show it here and call from it. Nothing is copied or sent anywhere.",
                textAlign = TextAlign.Center,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedButton(onClick = {
                if (asked) Diagnostics.open(context, Fix.APP_SETTINGS) else ask.launch(Manifest.permission.READ_CONTACTS)
            }) { Text(if (asked) "Allow in settings" else "Allow access") }
        }
        return
    }
    val shown = entries.filter { it.matches(search) }
    LazyColumn(Modifier.fillMaxSize()) {
        item {
            OutlinedTextField(
                search,
                { search = it },
                placeholder = { Text("Name or number") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
            )
        }
        if (shown.isEmpty()) {
            item { Empty(if (search.isBlank()) "No contacts with a number" else "Nothing found", "") }
        }
        items(shown, key = { it.key }) { contact ->
            Row(
                Modifier.fillMaxWidth().clickable { phone.dial(contact.number, contact.name) }
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Initials(contact.name)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text(contact.name, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(
                        listOf(contact.label, contact.number).filter { it.isNotBlank() }.joinToString(" · "),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
        item { Spacer(Modifier.height(24.dp)) }
    }
}

/** Every number in the address book, by name. */
private fun readContacts(context: Context): List<PhoneContact> {
    if (context.checkSelfPermission(Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED) return emptyList()
    val found = ArrayList<PhoneContact>()
    val columns = arrayOf(
        ContactsContract.CommonDataKinds.Phone._ID,
        ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME_PRIMARY,
        ContactsContract.CommonDataKinds.Phone.NUMBER,
        ContactsContract.CommonDataKinds.Phone.TYPE,
        ContactsContract.CommonDataKinds.Phone.LABEL,
    )
    context.contentResolver.query(
        ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
        columns,
        null,
        null,
        ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME_PRIMARY + " COLLATE LOCALIZED ASC",
    )?.use { cursor ->
        while (cursor.moveToNext()) {
            val number = cursor.getString(2).orEmpty()
            if (number.isBlank()) continue
            val label = ContactsContract.CommonDataKinds.Phone.getTypeLabel(context.resources, cursor.getInt(3), cursor.getString(4)).toString()
            found += PhoneContact(cursor.getLong(0).toString(), cursor.getString(1).orEmpty().ifEmpty { number }, label, number)
        }
    }
    // a contact synced from two accounts lists the same number twice, written two ways
    return found.distinctBy { it.name to cleaned(it.number) }
}

const val SETTINGS_PAGE = "settings"
const val VOICEMAIL_PAGE = "settings/voicemail"
private const val CALL_PAGE = "call:"
