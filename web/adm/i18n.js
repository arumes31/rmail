// Admin center interface language, the same mechanism as the webmail's
// i18n.js: English text is the key, German a table of translations, and a
// string without a translation stays English. t("{count} items", { count: 3 }).
// The admin token lives only in page memory, so a language change is applied
// in place (setLanguage + translatePage + a re-render) instead of a reload.
(() => {
  "use strict";

  const LANG_KEY = "rmail.adm.lang";

  const DE = {
    // Shell: top bar, footer, account and settings menus
    "Rmail admin center": "Rmail Admin Center",
    "Admin center": "Admin Center",
    Notifications: "Benachrichtigungen",
    Help: "Hilfe",
    Settings: "Einstellungen",
    Account: "Konto",
    "Admin sections": "Admin-Bereiche",
    "Section pages": "Bereichsseiten",
    "Open mail": "E-Mail öffnen",
    "Two-factor sign-in": "Zwei-Faktor-Anmeldung",
    Passkeys: "Passkeys",
    "Sign out": "Abmelden",
    "Signed in": "Angemeldet",
    "Role: {role}": "Rolle: {role}",
    "Compact table rows": "Kompakte Tabellenzeilen",
    "Normal table rows": "Normale Tabellenzeilen",
    "Language: automatic": "Sprache: automatisch",
    "Language: English": "Sprache: Englisch",
    "Language: Deutsch": "Sprache: Deutsch",
    "No monitoring alerts": "Keine Überwachungswarnungen",
    "Tip: / searches the current list; Escape closes menus and dialogs.": "Tipp: / durchsucht die aktuelle Liste; Esc schließt Menüs und Dialoge.",
    // Sign-in
    "Administrator access only": "Nur für Administratoren",
    "Sign in with an administrator account.": "Melden Sie sich mit einem Administratorkonto an.",
    "Admin user": "Admin-Benutzer",
    Password: "Kennwort",
    "Authenticator code": "Authenticator-Code",
    "Sign in": "Anmelden",
    "Sign in with a passkey": "Mit einem Passkey anmelden",
    "Your session has ended. Sign in again.": "Ihre Sitzung ist abgelaufen. Melden Sie sich erneut an.",
    "You have signed out.": "Sie haben sich abgemeldet.",
    "Enter your admin user and password.": "Geben Sie Admin-Benutzer und Kennwort ein.",
    "Enter the 6-digit code from your authenticator app.": "Geben Sie den 6-stelligen Code aus Ihrer Authenticator-App ein.",
    "The password or authenticator code was not accepted.": "Kennwort oder Authenticator-Code wurde nicht akzeptiert.",
    "The admin user or password was not accepted.": "Admin-Benutzer oder Kennwort wurde nicht akzeptiert.",
    "Admin sign-in is not available on this server.": "Die Admin-Anmeldung ist auf diesem Server nicht verfügbar.",
    "If no admin exists yet, create one on the server with: rmail admin add <username>":
      "Gibt es noch keinen Admin, legen Sie einen auf dem Server an mit: rmail admin add <Benutzername>",
    "Admin users are separate from mailboxes; enter an admin user name, not an email address.":
      "Admin-Benutzer sind von Postfächern getrennt; geben Sie einen Admin-Benutzernamen ein, keine E-Mail-Adresse.",
    "This browser does not support passkeys.": "Dieser Browser unterstützt keine Passkeys.",
    "Passkey sign-in is not available on this server.": "Die Anmeldung mit Passkey ist auf diesem Server nicht verfügbar.",
    // Common buttons, dialogs and lists
    Save: "Speichern",
    Cancel: "Abbrechen",
    OK: "OK",
    Delete: "Löschen",
    Remove: "Entfernen",
    Add: "Hinzufügen",
    New: "Neu",
    Edit: "Bearbeiten",
    Refresh: "Aktualisieren",
    Create: "Erstellen",
    Change: "Ändern",
    Import: "Importieren",
    Start: "Starten",
    Stop: "Stoppen",
    Clear: "Leeren",
    Upload: "Hochladen",
    Reload: "Neu laden",
    "Turn on": "Einschalten",
    "Turn off": "Ausschalten",
    "Check again": "Erneut prüfen",
    "Close dialog": "Dialog schließen",
    Search: "Suchen",
    "Search the list": "Liste durchsuchen",
    "Loading...": "Wird geladen...",
    "Select an item to view its details.": "Wählen Sie ein Element, um die Details zu sehen.",
    "No items match the current filter.": "Keine Elemente entsprechen dem Filter.",
    "There are no items to show.": "Es gibt keine Elemente.",
    "Showing {visible} of {total} items": "{visible} von {total} Elementen",
    "Not configured": "Nicht konfiguriert",
    "Could not load": "Konnte nicht geladen werden",
    "This feature is not configured on this server.": "Diese Funktion ist auf diesem Server nicht konfiguriert.",
    "This feature is not enabled on this server. See the operator documentation for the setting that enables it.":
      "Diese Funktion ist auf diesem Server nicht aktiviert. Die Betriebsdokumentation nennt die Einstellung, die sie einschaltet.",
    "Not available yet": "Noch nicht verfügbar",
    "This section has no backend in Rmail yet. It will appear here once the server supports it.":
      "Dieser Bereich hat in Rmail noch kein Backend. Er erscheint hier, sobald der Server ihn unterstützt.",
    "The server could not be reached.": "Der Server ist nicht erreichbar.",
    yes: "ja",
    no: "nein",
    // Navigation: sections
    overview: "Übersicht",
    recipients: "Empfänger",
    permissions: "Berechtigungen",
    organization: "Organisation",
    protection: "Schutz",
    "mail flow": "Nachrichtenfluss",
    mobile: "Mobil",
    reporting: "Berichte",
    servers: "Server",
    settings: "Einstellungen",
    // Navigation: pages
    mailboxes: "Postfächer",
    "aliases & groups": "Aliasse & Gruppen",
    migration: "Migration",
    "admin accounts": "Admin-Konten",
    "API tokens": "API-Tokens",
    "organization settings": "Organisationseinstellungen",
    sharing: "Freigaben",
    quarantine: "Quarantäne",
    "malware filter": "Schadsoftwarefilter",
    "spam filter": "Spamfilter",
    "allow & block lists": "Zulassungs- & Sperrlisten",
    "LLM antispam": "LLM-Antispam",
    DKIM: "DKIM",
    "DMARC reports": "DMARC-Berichte",
    "URL block list": "URL-Sperrliste",
    queue: "Warteschlange",
    rules: "Regeln",
    "delivery reports": "Zustellberichte",
    "message trace": "Nachrichtenverfolgung",
    "accepted domains": "Akzeptierte Domänen",
    "remote domains": "Remotedomänen",
    "send connectors": "Sendeconnectors",
    "mobile device access": "Zugriff mobiler Geräte",
    "mobile device mailboxes": "Postfächer mobiler Geräte",
    "mail traffic": "Nachrichtenverkehr",
    "sign-in log": "Anmeldeprotokoll",
    "mailbox usage": "Postfachnutzung",
    "server status": "Serverstatus",
    connections: "Verbindungen",
    certificates: "Zertifikate",
    Redis: "Redis",
    databases: "Datenbanken",
    backup: "Sicherung",
    logs: "Protokolle",
    "DNS health": "DNS-Zustand",
    "DNS lookup": "DNS-Abfrage",
    maintenance: "Wartung",
    server: "Server",
    DNSBL: "DNSBL",
    SRS: "SRS",
    "sender ownership": "Absenderberechtigung",
    cleaning: "Bereinigung",
    "size limits": "Größenlimits",
    privacy: "Datenschutz",
    "bad connections": "Schlechte Verbindungen",
    Sieve: "Sieve",
    performance: "Leistung",
    // Navigation: page descriptions
    "Health of the server at a glance. Each tile links to its page.": "Der Zustand des Servers auf einen Blick. Jede Kachel führt zu ihrer Seite.",
    "Messages waiting for outbound delivery.": "Nachrichten, die auf die Zustellung warten.",
    "Messages held by the antispam policy.": "Von der Antispam-Richtlinie zurückgehaltene Nachrichten.",
    "Signing keys per domain and the DNS records to publish.": "Signaturschlüssel pro Domäne und die zu veröffentlichenden DNS-Einträge.",
    "Actions taken on the spam score of inbound mail.": "Aktionen abhängig vom Spamwert eingehender E-Mails.",
    "Mail flow rules: conditions on sender, recipients, subject, headers, attachments or size, and the actions to take.":
      "Regeln für den Nachrichtenfluss: Bedingungen zu Absender, Empfängern, Betreff, Kopfzeilen, Anlagen oder Größe und die auszuführenden Aktionen.",
    "Admin-wide IP, domain and sender lists, and each mailbox's safe and blocked senders.":
      "Serverweite IP-, Domänen- und Absenderlisten sowie die sicheren und blockierten Absender jedes Postfachs.",
    "User mailboxes, forwarding and access.": "Benutzerpostfächer, Weiterleitung und Zugriff.",
    "Name, help contact, language and time zone shown to users.": "Name, Hilfekontakt, Sprache und Zeitzone, die Benutzer sehen.",
    "Calendars and address books mailboxes share with each other. Users manage their own shares in the webmail.":
      "Kalender und Adressbücher, die Postfächer miteinander teilen. Benutzer verwalten ihre Freigaben im Webmail.",
    "Find messages by sender, recipient or Message-ID and follow them from receipt to delivery (last 30 days).":
      "Nachrichten nach Absender, Empfänger oder Message-ID finden und vom Empfang bis zur Zustellung verfolgen (letzte 30 Tage).",
    "What happened to the messages a mailbox sent and received.": "Was mit den gesendeten und empfangenen Nachrichten eines Postfachs geschah.",
    "Virus and spam scanners checking inbound mail. Infected mail is rejected; a configured scanner that does not answer defers mail (451) instead of letting it through.":
      "Viren- und Spamscanner für eingehende E-Mails. Infizierte E-Mails werden abgelehnt; antwortet ein konfigurierter Scanner nicht, wird die Annahme verschoben (451), statt die E-Mail durchzulassen.",
    "The optional local classifier and LLM second opinion (ANTISPAM_CLASSIFIER_URL, ANTISPAM_LLM_URL). It can only make handling stricter.":
      "Der optionale lokale Klassifikator und die LLM-Zweitmeinung (ANTISPAM_CLASSIFIER_URL, ANTISPAM_LLM_URL). Sie können die Behandlung nur verschärfen.",
    "Recent IMAP, POP3 and ManageSieve sign-ins and failed attempts (kept in memory since the last restart).":
      "Letzte IMAP-, POP3- und ManageSieve-Anmeldungen und Fehlversuche (im Speicher seit dem letzten Neustart).",
    "Messages, spam and delivery results per day.": "Nachrichten, Spam und Zustellergebnisse pro Tag.",
    "Whether automatic replies (out of office) and automatic forwarding may go to each outside domain. * is the default for all others; a forward that is not allowed stays in the inbox.":
      "Ob automatische Antworten (Abwesenheit) und automatische Weiterleitungen an externe Domänen gehen dürfen. * ist die Vorgabe für alle anderen; eine nicht erlaubte Weiterleitung bleibt im Posteingang.",
    "Relay hosts (smarthosts) for outbound mail, per recipient domain or for all domains.": "Relayhosts (Smarthosts) für ausgehende E-Mails, pro Empfängerdomäne oder für alle Domänen.",
    "Version of this server and the state of its PostgreSQL database.": "Version dieses Servers und Zustand seiner PostgreSQL-Datenbank.",
    "Bearer tokens for scripts and automation. They have full admin rights; a token is shown only once.":
      "Bearer-Tokens für Skripte und Automatisierung. Sie haben volle Adminrechte; ein Token wird nur einmal angezeigt.",
    "Accounts that can sign in to this admin center. They are separate from mailboxes.": "Konten, die sich an diesem Admin Center anmelden können. Sie sind von Postfächern getrennt.",
    "Copy mail from another IMAP server into a mailbox, folder by folder with flags. Running a job again copies only new mail.":
      "E-Mails von einem anderen IMAP-Server ordnerweise mit Markierungen in ein Postfach kopieren. Ein erneuter Lauf kopiert nur neue E-Mails.",
    "Addresses without a mailbox that forward to one address (alias) or many (distribution group).":
      "Adressen ohne Postfach, die an eine Adresse (Alias) oder an viele (Verteilergruppe) weiterleiten.",
    "Domains this server receives mail for.": "Domänen, für die dieser Server E-Mails annimmt.",
    "Storage quotas per mailbox and domain.": "Speicherkontingente pro Postfach und Domäne.",
    "Queue, daily counters, service connections and monitoring thresholds.": "Warteschlange, Tageszähler, Dienstverbindungen und Überwachungsschwellen.",
    "Open client connections per service.": "Offene Clientverbindungen pro Dienst.",
    "Inbound mail with a link to one of these domains (or their subdomains) goes to Junk or is refused.":
      "Eingehende E-Mails mit einem Link zu einer dieser Domänen (oder ihren Subdomänen) landen in Junk oder werden abgelehnt.",
    "Open an aggregate report (XML or .gz) that a receiving provider sent to your rua address, and see which servers sent mail as your domain and whether SPF and DKIM passed.":
      "Einen Sammelbericht (XML oder .gz) öffnen, den ein empfangender Anbieter an Ihre rua-Adresse geschickt hat, und sehen, welche Server als Ihre Domäne gesendet haben und ob SPF und DKIM bestanden wurden.",
    "Phones and tablets syncing mail over ActiveSync (server URL: https://<mail host>/Microsoft-Server-ActiveSync, user name = mail address).":
      "Telefone und Tablets, die E-Mails per ActiveSync synchronisieren (Server-URL: https://<Mailhost>/Microsoft-Server-ActiveSync, Benutzername = E-Mail-Adresse).",
    "Block a device to stop it syncing, or remove its partnership so it starts over.": "Ein Gerät sperren, damit es nicht mehr synchronisiert, oder seine Partnerschaft entfernen, damit es neu beginnt.",
    "Recent server log lines (sign-ins, delivery, errors). Kept in memory; docker logs and SYSLOG_TARGET keep the full history.":
      "Aktuelle Serverprotokollzeilen (Anmeldungen, Zustellung, Fehler). Im Speicher gehalten; docker logs und SYSLOG_TARGET behalten den vollständigen Verlauf.",
    "Copies of mail, calendars, Sieve scripts, certificates, quarantine and DKIM keys in BACKUP_DIR. The PostgreSQL database is not included; dump it with pg_dump. Restore with: rmail backup restore <backup> <new data dir>, services stopped.":
      "Kopien von E-Mails, Kalendern, Sieve-Skripten, Zertifikaten, Quarantäne und DKIM-Schlüsseln in BACKUP_DIR. Die PostgreSQL-Datenbank ist nicht enthalten; sichern Sie sie mit pg_dump. Wiederherstellen mit: rmail backup restore <Sicherung> <neues Datenverzeichnis>, bei gestoppten Diensten.",
    "Flush cached Redis data.": "Zwischengespeicherte Redis-Daten leeren.",
    "MX, A/AAAA, SPF and DMARC of a domain, or the reverse DNS (PTR) of an IP address, as this server's resolver sees them.":
      "MX, A/AAAA, SPF und DMARC einer Domäne oder das Reverse-DNS (PTR) einer IP-Adresse, wie der Resolver dieses Servers sie sieht.",
    "Maintenance mode for inbound SMTP, and reloads of rmail's own components.": "Wartungsmodus für eingehendes SMTP und das Neuladen von rmails eigenen Komponenten.",
    "Host name and listeners.": "Hostname und Listener.",
    "DNS block lists checked for every inbound SMTP client.": "DNS-Sperrlisten, die für jeden eingehenden SMTP-Client geprüft werden.",
    "Sender rewriting, so forwarded mail still passes SPF at the receiver.": "Absender-Umschreibung, damit weitergeleitete E-Mails beim Empfänger SPF weiterhin bestehen.",
    "Which sender addresses a signed-in user may use.": "Welche Absenderadressen ein angemeldeter Benutzer verwenden darf.",
    "How long logs, traces and removed mail are kept.": "Wie lange Protokolle, Verfolgungsdaten und entfernte E-Mails aufbewahrt werden.",
    "Message and mailbox size limits.": "Größenlimits für Nachrichten und Postfächer.",
    "What the message trace records.": "Was die Nachrichtenverfolgung aufzeichnet.",
    "Early talkers and the per-address karma score. Addresses at or below the defer threshold get 421 at connect until their score recovers or you clear it.":
      "Vorzeitig sendende Clients und der Karma-Wert pro Adresse. Adressen auf oder unter der Verschiebeschwelle erhalten beim Verbinden 421, bis sich ihr Wert erholt oder Sie ihn löschen.",
    "Limits for users' mail filter scripts.": "Limits für die Mailfilter-Skripte der Benutzer.",
    "Delivery concurrency and timeouts.": "Parallelität und Zeitlimits der Zustellung.",
    // Overview
    Queue: "Warteschlange",
    Quarantine: "Quarantäne",
    Certificate: "Zertifikat",
    "Free disk space": "Freier Speicherplatz",
    Antispam: "Antispam",
    "Mail today": "E-Mails heute",
    "Sign-ins (24 h)": "Anmeldungen (24 h)",
    "Open connections": "Offene Verbindungen",
    Maintenance: "Wartung",
    unavailable: "nicht verfügbar",
    "not configured": "nicht konfiguriert",
    configured: "konfiguriert",
    "{count} messages": "{count} Nachrichten",
    "oldest {age}, {deferred} deferred": "älteste {age}, {deferred} verschoben",
    "{count} days": "{count} Tage",
    "expires {date}": "läuft ab am {date}",
    "expired {date}": "abgelaufen am {date}",
    "Check MX, SPF, DKIM and DMARC": "MX, SPF, DKIM und DMARC prüfen",
    "Open the check": "Prüfung öffnen",
    "{used}% used of {total}": "{used} % von {total} belegt",
    ok: "OK",
    "{names} not reachable": "{names} nicht erreichbar",
    "{count} received": "{count} empfangen",
    "{delivered} delivered, {spam} spam, {rejected} rejected": "{delivered} zugestellt, {spam} Spam, {rejected} abgelehnt",
    "{count} successful": "{count} erfolgreich",
    "{count} failed": "{count} fehlgeschlagen",
    "IMAP, POP3, SMTP and others": "IMAP, POP3, SMTP und weitere",
    on: "an",
    off: "aus",
    "Maintenance mode is on: inbound SMTP answers 421 (try again later).": "Wartungsmodus ist an: eingehendes SMTP antwortet mit 421 (später erneut versuchen).",
    Manage: "Verwalten",
    // Maintenance page
    "maintenance mode": "Wartungsmodus",
    "While maintenance mode is on, the MX and submission ports answer every new connection with 421 4.3.2 and the message below, so senders retry later and nothing is lost. IMAP, POP3, the webmail and the admin center keep working; the webmail shows the message as a banner.":
      "Solange der Wartungsmodus an ist, beantworten MX- und Submission-Port jede neue Verbindung mit 421 4.3.2 und der Nachricht unten. Absender versuchen es später erneut, nichts geht verloren. IMAP, POP3, Webmail und Admin Center arbeiten weiter; das Webmail zeigt die Nachricht als Banner.",
    "Maintenance mode on": "Wartungsmodus an",
    Message: "Nachricht",
    "One line, at most 200 characters. SMTP clients see it only when it is plain ASCII; otherwise a standard text.":
      "Eine Zeile, höchstens 200 Zeichen. SMTP-Clients sehen sie nur, wenn sie reines ASCII ist, sonst einen Standardtext.",
    "Maintenance mode is on.": "Wartungsmodus ist an.",
    "Maintenance mode is off.": "Wartungsmodus ist aus.",
    "component reloads": "Komponenten neu laden",
    "Reload rmail's own components without a restart. Each reload is safe to repeat. The DNS resolver and the rspamd, ClamAV and classifier sidecar clients keep no state between calls, so there is nothing to reset; other containers are restarted outside rmail.":
      "rmails eigene Komponenten ohne Neustart neu laden. Jeder Vorgang kann gefahrlos wiederholt werden. Der DNS-Resolver und die Clients für rspamd, ClamAV und den Klassifikator halten keinen Zustand zwischen Aufrufen, daher gibt es nichts zurückzusetzen; andere Container werden außerhalb von rmail neu gestartet.",
    "Admin settings from the database": "Admin-Einstellungen aus der Datenbank",
    "Sieve script library": "Sieve-Skriptbibliothek",
    "Settings reloaded from the database.": "Einstellungen aus der Datenbank neu geladen.",
    "Sieve scripts reloaded.": "Sieve-Skripte neu geladen.",
    // Queue and quarantine pages: filters, bulk actions, details
    Filter: "Filtern",
    "Select a message first.": "Wählen Sie zuerst eine Nachricht aus.",
    "Select messages first.": "Wählen Sie zuerst Nachrichten aus.",
    "{done} of {total} messages done.": "{done} von {total} Nachrichten erledigt.",
    "{count} senders added to the allow list.": "{count} Absender zur Zulassungsliste hinzugefügt.",
    Sender: "Absender",
    Recipient: "Empfänger",
    Recipients: "Empfänger",
    "Recipient domain": "Empfängerdomäne",
    "Any state": "Jeder Status",
    pending: "ausstehend",
    deferred: "zurückgestellt",
    failed: "fehlgeschlagen",
    delivered: "zugestellt",
    "Older than": "Älter als",
    "Any age": "Jedes Alter",
    "1 hour": "1 Stunde",
    "6 hours": "6 Stunden",
    "1 day": "1 Tag",
    "3 days": "3 Tage",
    "Retry now": "Jetzt erneut versuchen",
    "Retry all": "Alle erneut versuchen",
    "Retry selected": "Ausgewählte erneut versuchen",
    "Delete selected": "Ausgewählte löschen",
    "Delete queued messages?": "Nachrichten aus der Warteschlange löschen?",
    "{count} messages are removed from the queue and will not be delivered.":
      "{count} Nachrichten werden aus der Warteschlange entfernt und nicht zugestellt.",
    "{count} messages are removed from the queue, including their recipients in other groups.":
      "{count} Nachrichten werden aus der Warteschlange entfernt, auch für ihre Empfänger in anderen Gruppen.",
    "deferrals by domain and reason": "Zurückstellungen nach Domäne und Grund",
    Domain: "Domäne",
    Reason: "Grund",
    Messages: "Nachrichten",
    "Retry this group": "Diese Gruppe erneut versuchen",
    "Delete this group": "Diese Gruppe löschen",
    "no reply recorded": "keine Antwort aufgezeichnet",
    Attempts: "Versuche",
    Size: "Größe",
    "Next attempt": "Nächster Versuch",
    "Next retry": "Nächster Wiederholungsversuch",
    "delivery attempts": "Zustellversuche",
    "The message has no Message-ID, so its attempts cannot be looked up.":
      "Die Nachricht hat keine Message-ID, daher lassen sich ihre Versuche nicht nachschlagen.",
    "No delivery attempts recorded yet.": "Noch keine Zustellversuche aufgezeichnet.",
    "The message trace is not available.": "Die Nachrichtenverfolgung ist nicht verfügbar.",
    "Any reason": "Jeder Grund",
    phishing: "Phishing",
    "spam score": "Spam-Wert",
    other: "Sonstiges",
    "Score from": "Wert ab",
    "Held from": "Zurückgehalten ab",
    "Held until": "Zurückgehalten bis",
    Release: "Freigeben",
    "Release messages?": "Nachrichten freigeben?",
    "{count} messages are delivered to their recipients.": "{count} Nachrichten werden an ihre Empfänger zugestellt.",
    "Delete held messages?": "Zurückgehaltene Nachrichten löschen?",
    "{count} messages are deleted permanently.": "{count} Nachrichten werden endgültig gelöscht.",
    "Release and allow sender": "Freigeben und Absender zulassen",
    "Release and allow senders?": "Freigeben und Absender zulassen?",
    "Release and allow": "Freigeben und zulassen",
    "{count} messages are delivered and their senders are added to the admin-wide allow list (their spam score is lowered from now on).":
      "{count} Nachrichten werden zugestellt und ihre Absender in die serverweite Zulassungsliste aufgenommen (ihr Spam-Wert wird künftig gesenkt).",
    From: "Von",
    To: "An",
    Subject: "Betreff",
    Score: "Wert",
    Held: "Zurückgehalten",
    "Spam score": "Spam-Wert",
    "held message": "zurückgehaltene Nachricht",
    "why held": "Grund der Zurückhaltung",
    Classifier: "Klassifikator",
    "Classifier scores": "Klassifikator-Werte",
    "Rspamd symbols": "Rspamd-Symbole",
    "Virus scan": "Virenprüfung",
    "Infected mail is rejected, never held.": "Infizierte Mail wird abgewiesen, nie zurückgehalten.",
    "not recorded": "nicht aufgezeichnet",
    headers: "Kopfzeilen",
    attachments: "Anhänge",
    none: "keine",
    "preview (text only)": "Vorschau (nur Text)",
    "No text part.": "Kein Textteil.",
    "The preview is shortened; the message is longer.": "Die Vorschau ist gekürzt; die Nachricht ist länger.",

    // Mailboxes: bulk actions, detail page, shared access, quota notices
    Open: "Öffnen",
    Enable: "Aktivieren",
    Disable: "Deaktivieren",
    Close: "Schließen",
    "Set quota": "Kontingent festlegen",
    "Add to group": "Zu Gruppe hinzufügen",
    "Sign out everywhere": "Überall abmelden",
    "Sign out everywhere?": "Überall abmelden?",
    "All webmail sessions of {address} end now (also passkey sign-ins). Not covered: mail apps using IMAP, POP3, SMTP, CalDAV/CardDAV or ActiveSync with a saved password keep working until the password is changed.":
      "Alle Webmail-Sitzungen von {address} enden sofort (auch Passkey-Anmeldungen). Nicht abgedeckt: Mail-Apps mit gespeichertem Passwort über IMAP, POP3, SMTP, CalDAV/CardDAV oder ActiveSync arbeiten weiter, bis das Passwort geändert wird.",
    "{count} session(s) ended.": "{count} Sitzung(en) beendet.",
    "Back to mailboxes": "Zurück zu den Postfächern",
    "Open details": "Details öffnen",
    "Select a mailbox first.": "Wählen Sie zuerst ein Postfach aus.",
    "Select all": "Alle auswählen",
    "Select {name}": "{name} auswählen",
    "Working on {done} of {total}...": "Bearbeite {done} von {total} ...",
    done: "erledigt",
    "{ok} done, {failed} failed.": "{ok} erledigt, {failed} fehlgeschlagen.",
    "{count} address(es) will be deleted:": "{count} Adresse(n) werden gelöscht:",
    "and {count} more": "und {count} weitere",
    "They can no longer sign in or receive mail. Stored messages are kept for 30 days, then deleted. Calendars, contacts, filters, quarantine entries and shared access are removed.":
      "Sie können sich nicht mehr anmelden und keine Mail mehr empfangen. Gespeicherte Nachrichten bleiben 30 Tage erhalten und werden dann gelöscht. Kalender, Kontakte, Filter, Quarantäne-Einträge und freigegebene Zugriffe werden entfernt.",
    "Still forwarding to them: {list}": "Leiten noch dorthin weiter: {list}",
    "Type {word} to confirm": "Zur Bestätigung {word} eingeben",
    "Delete mailboxes?": "Postfächer löschen?",
    "Delete mailboxes": "Postfächer löschen",
    "Enable mailboxes": "Postfächer aktivieren",
    "Disable mailboxes": "Postfächer deaktivieren",
    "Limit (MB)": "Limit (MB)",
    "For {count} mailbox(es).": "Für {count} Postfach/Postfächer.",
    "Enter a limit of at least 1 MB.": "Geben Sie ein Limit von mindestens 1 MB ein.",
    "Create an alias or group first.": "Legen Sie zuerst einen Alias oder eine Gruppe an.",
    "Alias or group": "Alias oder Gruppe",
    "Adds {count} address(es) as members.": "Fügt {count} Adresse(n) als Mitglieder hinzu.",
    "Display name": "Anzeigename",
    "Email address": "E-Mail-Adresse",
    Type: "Typ",
    State: "Status",
    Quota: "Kontingent",
    "Last activity": "Letzte Aktivität",
    "Forwards to": "Leitet weiter an",
    "Domain admin": "Domänenadministrator",
    "Password set": "Passwort gesetzt",
    "This mailbox is {percent} full.": "Dieses Postfach ist zu {percent} voll.",
    Overview: "Übersicht",
    Aliases: "Aliasse",
    Forwarding: "Weiterleitung",
    forwarding: "Weiterleitung",
    Rules: "Regeln",
    Devices: "Geräte",
    "Sign-ins": "Anmeldungen",
    "Shared access": "Freigegebener Zugriff",
    Created: "Erstellt",
    unknown: "unbekannt",
    Expires: "Läuft ab",
    expiry: "Ablauf",
    "Keeps a copy": "Behält eine Kopie",
    "Only full administrators can see this.": "Nur vollständige Administratoren können das sehen.",
    "No alias or group delivers to this mailbox.": "Kein Alias und keine Gruppe stellt an dieses Postfach zu.",
    "Filter scripts are not stored on this server (SIEVE_STORE_DIR is not set).":
      "Filterskripte werden auf diesem Server nicht gespeichert (SIEVE_STORE_DIR ist nicht gesetzt).",
    "This mailbox has no inbox rules or filter script.": "Dieses Postfach hat keine Posteingangsregeln und kein Filterskript.",
    "Read-only: the user edits inbox rules in the webmail settings.":
      "Nur lesbar: Der Benutzer bearbeitet Posteingangsregeln in den Webmail-Einstellungen.",
    "No phone or tablet syncs this mailbox over ActiveSync.": "Kein Telefon oder Tablet synchronisiert dieses Postfach über ActiveSync.",
    Device: "Gerät",
    "Last sync": "Letzte Synchronisierung",
    "IMAP, POP3 and ManageSieve sign-ins since the last restart.": "IMAP-, POP3- und ManageSieve-Anmeldungen seit dem letzten Neustart.",
    Time: "Zeit",
    Service: "Dienst",
    "Client IP": "Client-IP",
    Result: "Ergebnis",
    "People listed here open this mailbox read-only in their webmail (mailbox switcher at the top). They cannot send as it or change its messages.":
      "Die hier genannten Personen öffnen dieses Postfach schreibgeschützt in ihrem Webmail (Postfachauswahl oben). Sie können nicht in seinem Namen senden und seine Nachrichten nicht ändern.",
    "Forward-only addresses have no mailbox to share.": "Reine Weiterleitungsadressen haben kein Postfach zum Freigeben.",
    "Give access to": "Zugriff geben für",
    "Address of another mailbox.": "Adresse eines anderen Postfachs.",
    "Grant access": "Zugriff gewähren",
    "Access granted.": "Zugriff gewährt.",
    "Access removed.": "Zugriff entfernt.",
    "this mailbox can open": "dieses Postfach kann öffnen",
    "Expires after": "Läuft ab nach",
    "Optional. After this day the address rejects mail like an unknown address.":
      "Optional. Nach diesem Tag weist die Adresse Mail wie eine unbekannte Adresse ab.",
    "notice mails": "Hinweis-Mails",
    "Mail users when their mailbox reaches 80 % and 95 % of its quota":
      "Benutzer per Mail benachrichtigen, wenn ihr Postfach 80 % und 95 % des Kontingents erreicht",
    "One mail per crossing, not repeated while the mailbox stays above it. Uses the usage of the last recalculation.":
      "Eine Mail pro Überschreitung, keine Wiederholung, solange das Postfach darüber bleibt. Verwendet die Belegung der letzten Neuberechnung.",
    "Quota notices on.": "Kontingent-Hinweise an.",
    "Quota notices off.": "Kontingent-Hinweise aus.",
    // DNS wizard, domain health, blocklists, certificates
    "The DNS records each accepted domain needs, compared with what other mail servers see, a health score, and the blocklist status of the server IPs.":
      "Die DNS-Einträge, die jede akzeptierte Domäne braucht, verglichen mit dem, was andere Mailserver sehen, eine Bewertung und der Blocklisten-Status der Server-IPs.",
    "The TLS certificate of the mail services: expiry, issuer, renewal and replacement.":
      "Das TLS-Zertifikat der Maildienste: Ablauf, Aussteller, Erneuerung und Austausch.",
    "Publish an MX record for the domain that points at this server's hostname.":
      "Einen MX-Eintrag für die Domäne veröffentlichen, der auf den Hostnamen dieses Servers zeigt.",
    "Publish exactly one SPF TXT record that includes this server, for example the suggested record.":
      "Genau einen SPF-TXT-Eintrag veröffentlichen, der diesen Server einschließt, zum Beispiel den vorgeschlagenen Eintrag.",
    "Create a DKIM key on the DKIM page and publish its TXT record exactly as shown.":
      "Auf der DKIM-Seite einen DKIM-Schlüssel erstellen und seinen TXT-Eintrag genau wie angezeigt veröffentlichen.",
    "Publish a _dmarc TXT record: start with p=none, then use p=quarantine or p=reject once SPF and DKIM pass.":
      "Einen _dmarc-TXT-Eintrag veröffentlichen: mit p=none beginnen, dann p=quarantine oder p=reject verwenden, sobald SPF und DKIM bestehen.",
    "Ask your hosting or IP provider to set the reverse DNS (PTR) of the server IP to the mail hostname; the hostname must resolve back to that IP.":
      "Den Hosting- oder IP-Anbieter bitten, den Reverse-DNS-Eintrag (PTR) der Server-IP auf den Mail-Hostnamen zu setzen; der Hostname muss wieder auf diese IP auflösen.",
    "Find out why the IP is listed (open relay, hacked account, spam), fix the cause, then request removal on the blocklist's website.":
      "Herausfinden, warum die IP gelistet ist (offenes Relay, gehacktes Konto, Spam), die Ursache beheben und dann auf der Website der Blockliste die Entfernung beantragen.",
    "Record value copied.": "Eintragswert kopiert.",
    "Copy failed; select the value manually.": "Kopieren fehlgeschlagen; den Wert manuell markieren.",
    "Health score": "Bewertung",
    "Checks that could not run are left out.": "Prüfungen, die nicht laufen konnten, werden nicht gewertet.",
    "Set OUTBOUND_DNS_SERVER to check the published records.": "OUTBOUND_DNS_SERVER setzen, um die veröffentlichten Einträge zu prüfen.",
    checks: "Prüfungen",
    Check: "Prüfung",
    Finding: "Befund",
    "How to fix": "So beheben",
    "records to publish": "zu veröffentlichende Einträge",
    Name: "Name",
    Value: "Wert",
    "Published now": "Derzeit veröffentlicht",
    optional: "optional",
    "(none)": "(keiner)",
    mismatch: "abweichend",
    missing: "fehlt",
    "not checked": "nicht geprüft",
    Copy: "Kopieren",
    "PTR records are set by whoever owns the IP address (your hosting or IP provider), not in the domain's zone.":
      "PTR-Einträge setzt der Inhaber der IP-Adresse (Ihr Hosting- oder IP-Anbieter), nicht die Zone der Domäne.",
    "MTA-STS and TLS-RPT are not suggested: rmail does not serve an MTA-STS policy or collect TLS reports. DMARC has no rua= because rmail does not collect DMARC reports.":
      "MTA-STS und TLS-RPT werden nicht vorgeschlagen: rmail stellt keine MTA-STS-Richtlinie bereit und sammelt keine TLS-Berichte. DMARC hat kein rua=, weil rmail keine DMARC-Berichte sammelt.",
    "Add an accepted domain first.": "Zuerst eine akzeptierte Domäne hinzufügen.",
    "The records this domain needs, compared with what DNS returns now.":
      "Die Einträge, die diese Domäne braucht, verglichen mit dem, was DNS jetzt liefert.",
    "Looking up...": "Wird abgefragt...",
    blocklists: "Blocklisten",
    Blocklists: "Blocklisten",
    "Blocklist monitoring needs OUTBOUND_DNS_SERVER.": "Die Blocklisten-Überwachung braucht OUTBOUND_DNS_SERVER.",
    "The first check is running.": "Die erste Prüfung läuft.",
    "Not checked yet.": "Noch nicht geprüft.",
    "Last check {time}; IPs from {source}.": "Letzte Prüfung {time}; IPs aus {source}.",
    "the settings below": "den Einstellungen unten",
    "reverse DNS": "Reverse-DNS",
    "no PTR record": "kein PTR-Eintrag",
    listed: "gelistet",
    "not listed": "nicht gelistet",
    "check not possible via this resolver": "Prüfung über diesen Resolver nicht möglich",
    "lookup failed": "Abfrage fehlgeschlagen",
    "IP address": "IP-Adresse",
    Blocklist: "Blockliste",
    "Blocklist zones": "Blocklisten-Zonen",
    'Up to 10, comma-separated. Spamhaus refuses queries from public resolvers (shown as "check not possible").':
      'Bis zu 10, durch Kommas getrennt. Spamhaus lehnt Abfragen über öffentliche Resolver ab (angezeigt als „Prüfung nicht möglich“).',
    "Public IP addresses": "Öffentliche IP-Adressen",
    "Leave empty to use the A/AAAA records of the mail hostname.": "Leer lassen, um die A/AAAA-Einträge des Mail-Hostnamens zu verwenden.",
    "Saved.": "Gespeichert.",
    "Check now": "Jetzt prüfen",
    "All checks passed.": "Alle Prüfungen bestanden.",
    "No failed checks; some could not run.": "Keine fehlgeschlagenen Prüfungen; einige konnten nicht laufen.",
    Checks: "Prüfungen",
    "not checked yet": "noch nicht geprüft",
    "no public IP known": "keine öffentliche IP bekannt",
    "Enter it on the DNS health page": "Auf der Seite DNS-Zustand eintragen",
    "{count} listed": "{count} gelistet",
    "check not possible": "Prüfung nicht möglich",
    "No blocklist could be checked; see the DNS health page.": "Keine Blockliste konnte geprüft werden; siehe Seite DNS-Zustand.",
    "{count} checks not possible via this resolver": "{count} Prüfungen über diesen Resolver nicht möglich",
    "checked {time}": "geprüft {time}",
    "A server IP is on a blocklist: {where}. Receivers may reject mail from this server.":
      "Eine Server-IP steht auf einer Blockliste: {where}. Empfänger lehnen E-Mails dieses Servers möglicherweise ab.",
    Details: "Details",
    "current certificate": "aktuelles Zertifikat",
    "No TLS certificate is configured.": "Es ist kein TLS-Zertifikat konfiguriert.",
    certificate: "Zertifikat",
    "Valid until": "Gültig bis",
    Issuer: "Aussteller",
    Names: "Namen",
    "Managed by ACME": "Von ACME verwaltet",
    Yes: "Ja",
    No: "Nein",
    "The group no longer exists.": "Die Gruppe existiert nicht mehr.",
    // Security, audit log, API token scopes, app passwords
    security: "Sicherheit",
    "audit log": "Überwachungsprotokoll",
    "Two-factor enforcement, the admin IP allowlist, sign-in lockout and security alerts.":
      "Pflicht zur Zwei-Faktor-Anmeldung, IP-Zulassungsliste für Admins, Anmeldesperre und Sicherheitswarnungen.",
    "Every admin change: who, what, when and from where.": "Jede Admin-Änderung: wer, was, wann und von wo.",
    "Bearer tokens for scripts and automation, with full or read-only admin rights; a token is shown only once.":
      "Bearer-Token für Skripte und Automatisierung, mit vollen oder nur lesenden Admin-Rechten; ein Token wird nur einmal angezeigt.",
    never: "nie",
    "read-only": "nur lesen",
    "full access": "Vollzugriff",
    Access: "Zugriff",
    "A read-only token can only read (GET requests).": "Ein Nur-Lesen-Token kann nur lesen (GET-Anfragen).",
    "Last used": "Zuletzt verwendet",
    Owner: "Besitzer",
    "No address is blocked. Repeated failed IMAP, POP3 or ManageSieve sign-ins block an address; the limits are under permissions > security.":
      "Keine Adresse ist gesperrt. Wiederholt fehlgeschlagene IMAP-, POP3- oder ManageSieve-Anmeldungen sperren eine Adresse; die Grenzen stehen unter Berechtigungen > Sicherheit.",
    "two-factor sign-in": "Zwei-Faktor-Anmeldung",
    "Require two-factor sign-in for admin accounts": "Zwei-Faktor-Anmeldung für Admin-Konten verlangen",
    "ADMIN_REQUIRE_MFA=true in the server environment keeps this on.":
      "ADMIN_REQUIRE_MFA=true in der Serverumgebung lässt dies eingeschaltet.",
    "Accounts without an authenticator app or passkey can then only set one up after signing in. You need one on your own account to turn this on.":
      "Konten ohne Authenticator-App oder Passkey können nach der Anmeldung dann nur eines einrichten. Zum Einschalten brauchen Sie selbst eines.",
    "Two-factor setting saved.": "Zwei-Faktor-Einstellung gespeichert.",
    "admin IP allowlist": "IP-Zulassungsliste für Admins",
    "Allowed addresses": "Zugelassene Adressen",
    "One address or network (CIDR) per line. Empty allows every address. The list must include your own address.":
      "Eine Adresse oder ein Netz (CIDR) pro Zeile. Leer lässt jede Adresse zu. Die Liste muss Ihre eigene Adresse enthalten.",
    "Your address: {ip}": "Ihre Adresse: {ip}",
    "ADMIN_IP_ALLOWLIST=off in the server environment: the list is ignored.":
      "ADMIN_IP_ALLOWLIST=off in der Serverumgebung: die Liste wird ignoriert.",
    "Allowlist saved.": "Zulassungsliste gespeichert.",
    "sign-in lockout": "Anmeldesperre",
    "Failed attempts": "Fehlversuche",
    "3 to 100, counted per client address.": "3 bis 100, gezählt pro Client-Adresse.",
    "Within (seconds)": "Innerhalb von (Sekunden)",
    "60 to 86400.": "60 bis 86400.",
    "Block for (seconds)": "Sperren für (Sekunden)",
    "60 to 604800. Applies to IMAP, POP3 and ManageSieve.": "60 bis 604800. Gilt für IMAP, POP3 und ManageSieve.",
    "SMTP, webmail, calendar and ActiveSync sign-ins pause for the window after the same number of failures (now {attempts} in {window} s). Admin sign-ins have their own fixed limit.":
      "SMTP-, Webmail-, Kalender- und ActiveSync-Anmeldungen pausieren nach ebenso vielen Fehlversuchen für das Zeitfenster (derzeit {attempts} in {window} s). Admin-Anmeldungen haben eine eigene feste Grenze.",
    "Lockout settings saved.": "Sperreinstellungen gespeichert.",
    "security alerts (7 days)": "Sicherheitswarnungen (7 Tage)",
    "Alerts are unavailable right now.": "Warnungen sind gerade nicht verfügbar.",
    "Admin sign-in from a new address": "Admin-Anmeldung von einer neuen Adresse",
    "Second factor removed": "Zweiter Faktor entfernt",
    "Security setting changed": "Sicherheitseinstellung geändert",
    "Blocked address released": "Gesperrte Adresse freigegeben",
    "Address blocked after failed sign-ins": "Adresse nach Fehlanmeldungen gesperrt",
    "{ip} until {time}": "{ip} bis {time}",
    "Many failed sign-ins": "Viele fehlgeschlagene Anmeldungen",
    "{count} failed mailbox sign-ins in the last 24 hours": "{count} fehlgeschlagene Postfach-Anmeldungen in den letzten 24 Stunden",
    "No security alerts.": "Keine Sicherheitswarnungen.",
    Alert: "Warnung",
    Who: "Wer",
    "Part of the actor, for example admin:ops.": "Teil des Akteurs, zum Beispiel admin:ops.",
    Action: "Aktion",
    "Start of the action, for example token. or mailbox.": "Anfang der Aktion, zum Beispiel token. oder mailbox.",
    Since: "Seit",
    Until: "Bis einschließlich",
    Text: "Text",
    "Searches the target, details and client address.": "Durchsucht Ziel, Details und Client-Adresse.",
    "Load more": "Mehr laden",
    Target: "Ziel",
    "No audit entries match.": "Keine passenden Protokolleinträge.",
    "App passwords": "App-Kennwörter",
    "Extra passwords for mail apps (IMAP, POP3, SMTP, calendars and contacts, ActiveSync). They never open the webmail. Revoking one stops only the app that uses it.":
      "Zusätzliche Kennwörter für Mail-Apps (IMAP, POP3, SMTP, Kalender und Kontakte, ActiveSync). Sie öffnen nie das Webmail. Ein Widerruf stoppt nur die App, die es verwendet.",
    "Forward-only addresses have no mailbox to sign in to.": "Reine Weiterleitungsadressen haben kein Postfach zum Anmelden.",
    "{name} - created {created}, last used {used}": "{name} - erstellt {created}, zuletzt verwendet {used}",
    Revoke: "Widerrufen",
    "Revoke app password?": "App-Kennwort widerrufen?",
    'The app using "{name}" stops signing in.': "Die App mit „{name}“ kann sich nicht mehr anmelden.",
    "App password revoked.": "App-Kennwort widerrufen.",
    "No app passwords.": "Keine App-Kennwörter.",
    'Which app or device it is for, for example "phone".': "Für welche App oder welches Gerät, zum Beispiel „Telefon“.",
    "Create app password": "App-Kennwort erstellen",
    "Copy the app password now": "App-Kennwort jetzt kopieren",
    "{password}\n\nEnter it in the app instead of the mailbox password. It will not be shown again.":
      "{password}\n\nGeben Sie es in der App statt des Postfachkennworts ein. Es wird nicht noch einmal angezeigt.",
    Done: "Fertig",
    // Spam review, Bayes, rule order, tester and templates
    "From template": "Aus Vorlage",
    "Hits": "Treffer",
    "Hits since start or last change": "Treffer seit Start oder letzter Änderung",
    "order": "Reihenfolge",
    "Rules run from top to bottom. Drag a rule or use the arrow buttons, then save the order.": "Regeln laufen von oben nach unten. Ziehen Sie eine Regel oder nutzen Sie die Pfeiltasten und speichern Sie dann die Reihenfolge.",
    "Move up": "Nach oben",
    "Move down": "Nach unten",
    "disabled": "deaktiviert",
    "Save order": "Reihenfolge speichern",
    "Rule order saved.": "Regelreihenfolge gespeichert.",
    "test a message": "Nachricht testen",
    "Checks a sample message against the saved rules and shows which match and what would happen. Nothing is delivered and hit counters do not change.": "Prüft eine Beispielnachricht gegen die gespeicherten Regeln und zeigt, welche zutreffen und was passieren würde. Es wird nichts zugestellt und die Trefferzähler ändern sich nicht.",
    "Inbound (MX)": "Eingehend (MX)",
    "Outbound (submission)": "Ausgehend (Submission)",
    "Direction": "Richtung",
    "Comma-separated addresses.": "Adressen, durch Kommas getrennt.",
    "Message (optional)": "Nachricht (optional)",
    "Paste a full message with headers to test header and attachment conditions. When given, it is used instead of the subject field.": "Fügen Sie eine vollständige Nachricht mit Kopfzeilen ein, um Kopfzeilen- und Anhangsbedingungen zu testen. Wenn angegeben, wird sie statt des Betreff-Felds verwendet.",
    "Test": "Testen",
    "Rejected: {text}": "Abgelehnt: {text}",
    "Quarantined": "In Quarantäne",
    "Delivered to Junk": "In Junk zugestellt",
    "Adds headers: {headers}": "Fügt Kopfzeilen hinzu: {headers}",
    "Recipients: {list}": "Empfänger: {list}",
    "Matching rules: {names}.": "Zutreffende Regeln: {names}.",
    "No change.": "Keine Änderung.",
    "No rule matches this message.": "Keine Regel trifft auf diese Nachricht zu.",
    "No templates are available.": "Es sind keine Vorlagen verfügbar.",
    "Template": "Vorlage",
    "New rule from template": "Neue Regel aus Vorlage",
    "Continue": "Weiter",
    "Newsletters to Junk": "Newsletter in Junk",
    "Mail with a List-Unsubscribe header (newsletters, mailing lists) goes to the Junk folder.": "Mails mit List-Unsubscribe-Kopfzeile (Newsletter, Mailinglisten) landen im Junk-Ordner.",
    "Quarantine executable attachments": "Ausführbare Anhänge in Quarantäne",
    "Holds inbound mail with program or script attachments for review.": "Hält eingehende Mails mit Programm- oder Skriptanhängen zur Prüfung zurück.",
    "Tag external senders": "Externe Absender markieren",
    "Every message arriving over the MX comes from outside; this adds a header clients and Sieve filters can show or sort on.": "Jede über den MX eingehende Nachricht kommt von außen; dies fügt eine Kopfzeile hinzu, die Clients und Sieve-Filter anzeigen oder zum Sortieren nutzen können.",
    "Reject very large messages": "Sehr große Nachrichten ablehnen",
    "Refuses inbound messages over 25 MB with a clear error.": "Lehnt eingehende Nachrichten über 25 MB mit einer klaren Fehlermeldung ab.",
    "Copy a domain's mail to an archive": "Mails einer Domain in ein Archiv kopieren",
    "Delivers a copy of mail from one sender domain to an archive mailbox. Replace both example addresses.": "Stellt eine Kopie der Mails einer Absenderdomain in ein Archivpostfach zu. Ersetzen Sie beide Beispieladressen.",
    "Archive copy": "Archivkopie",
    "observe-mode verdicts": "Urteile im Beobachtungsmodus",
    "The last {limit} verdicts of the classifier in observe mode (ANTISPAM_MODE=observe), kept in memory since the last restart. Only sender, recipient, subject, label and scores are kept, never the message body.": "Die letzten {limit} Urteile des Klassifikators im Beobachtungsmodus (ANTISPAM_MODE=observe), seit dem letzten Neustart im Speicher. Gespeichert werden nur Absender, Empfänger, Betreff, Label und Werte, nie der Nachrichtentext.",
    "All labels": "Alle Labels",
    "Label": "Label",
    "Scores": "Werte",
    "Time taken": "Dauer",
    "threshold simulation": "Schwellenwert-Simulation",
    "How many of the verdicts above would go to Junk or quarantine at other classifier thresholds. An estimate from the raw classifier scores: the heuristic adjustment and the LLM opinion are not included.": "Wie viele der obigen Urteile bei anderen Klassifikator-Schwellen in Junk oder Quarantäne landen würden. Eine Schätzung aus den reinen Klassifikatorwerten: Heuristik-Anpassung und LLM-Einschätzung sind nicht enthalten.",
    "0 to 1.": "0 bis 1.",
    "Junk from spam score": "Junk ab Spam-Wert",
    "Quarantine from phishing score": "Quarantäne ab Phishing-Wert",
    "Of {total} scored messages, {junk} would go to Junk, {quarantine} to quarantine and {inbox} to the inbox. {unscored} had no classifier score.": "Von {total} bewerteten Nachrichten würden {junk} in Junk, {quarantine} in Quarantäne und {inbox} in den Posteingang gehen. {unscored} hatten keinen Klassifikatorwert.",
    "Bayes statistics (rspamd)": "Bayes-Statistik (rspamd)",
    "Not available: {reason}.": "Nicht verfügbar: {reason}.",
    "rspamd is not configured": "rspamd ist nicht konfiguriert",
    "controller unreachable": "Controller nicht erreichbar",
    "unexpected answer": "unerwartete Antwort",
    "Scanned: {scanned} · learned: {learned}. Users train the filter by moving mail into or out of Junk.": "Geprüft: {scanned} · gelernt: {learned}. Benutzer trainieren den Filter, indem sie Mails in Junk oder aus Junk verschieben.",
    "Class": "Klasse",
    "Backend": "Backend",
    "Learned messages": "Gelernte Nachrichten",
    "Users": "Benutzer",
    "rspamd reports no Bayes statistics.": "rspamd meldet keine Bayes-Statistik.",
    // Device setup (mailbox detail)
    "Device setup": "Geräteeinrichtung",
    "Forward-only addresses have no mailbox to set up on a device.": "Reine Weiterleitungsadressen haben kein Postfach, das auf einem Gerät eingerichtet werden kann.",
    "The profile is not signed, so iOS shows it as \"Unverified\". Without an app password it contains no password: the device asks for it.": "Das Profil ist nicht signiert, daher zeigt iOS es als „Nicht überprüft“ an. Ohne App-Kennwort enthält es kein Kennwort: Das Gerät fragt danach.",
    "Mail, calendar and contacts (IMAP, CalDAV, CardDAV)": "E-Mail, Kalender und Kontakte (IMAP, CalDAV, CardDAV)",
    "Exchange ActiveSync": "Exchange ActiveSync",
    "Account type": "Kontotyp",
    "Show QR code": "QR-Code anzeigen",
    "Download profile": "Profil herunterladen",
    "iPhone and iPad": "iPhone und iPad",
    "QR code for the iPhone and iPad profile": "QR-Code für das iPhone- und iPad-Profil",
    "Scan with the camera within {minutes} minutes. The link works once.": "Innerhalb von {minutes} Minuten mit der Kamera scannen. Der Link funktioniert nur einmal.",
    "Android and other apps": "Android und andere Apps",
    "Manual settings": "Manuelle Einstellungen",
    "Username": "Benutzername",
    "ActiveSync server": "ActiveSync-Server",
    "QR code with the manual settings": "QR-Code mit den manuellen Einstellungen",
    "Create an app password for this device": "Ein App-Kennwort für dieses Gerät erstellen",
    "The profile then contains a new app password: hand it only to the mailbox owner's device.": "Das Profil enthält dann ein neues App-Kennwort: Geben Sie es nur an das Gerät des Postfachinhabers weiter.",
    "App password \"{name}\" created. It is only in this profile.": "App-Kennwort „{name}“ erstellt. Es steht nur in diesem Profil.",
  };

  const TABLES = { de: DE };

  function stored() {
    try {
      return localStorage.getItem(LANG_KEY) || "";
    } catch {
      return "";
    }
  }

  // The chosen language, else the browser's, else English.
  function language() {
    const chosen = stored();
    if (chosen === "en" || TABLES[chosen]) return chosen;
    const browser = (navigator.language || "en").slice(0, 2).toLowerCase();
    return TABLES[browser] ? browser : "en";
  }

  let lang = language();
  let table = TABLES[lang] || {};
  const has = (key) => Object.prototype.hasOwnProperty.call(table, key);

  function t(text, vars) {
    let out = has(text) ? table[text] : text;
    if (vars) out = out.replace(/\{(\w+)\}/g, (all, name) => (name in vars ? String(vars[name]) : all));
    return out;
  }

  // English originals of the static page, so a switch back to English works.
  const originalText = new WeakMap();
  const originalAttributes = new WeakMap();

  // The static page: text nodes and labels whose English text matches a key.
  function translatePage(root) {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if (!originalText.has(node)) originalText.set(node, node.nodeValue);
      const english = originalText.get(node);
      const key = english.trim();
      node.nodeValue = key && has(key) ? english.replace(key, table[key]) : english;
    }
    for (const element of root.querySelectorAll("[title], [aria-label], [placeholder]")) {
      if (!originalAttributes.has(element)) originalAttributes.set(element, {});
      const originals = originalAttributes.get(element);
      for (const name of ["title", "aria-label", "placeholder"]) {
        if (!element.hasAttribute(name)) continue;
        if (!(name in originals)) originals[name] = element.getAttribute(name);
        element.setAttribute(name, t(originals[name]));
      }
    }
  }

  // "" is automatic (browser language); takes effect at once.
  function setLanguage(value) {
    try {
      if (value) localStorage.setItem(LANG_KEY, value);
      else localStorage.removeItem(LANG_KEY);
    } catch {
      // Private mode: the choice lasts for this page only.
    }
    lang = value === "en" || TABLES[value] ? value : language();
    table = TABLES[lang] || {};
    document.documentElement.lang = lang;
  }

  document.documentElement.lang = lang;
  window.RmailI18n = {
    t,
    setLanguage,
    chosen: stored,
    translatePage,
    get lang() {
      return lang;
    },
  };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => translatePage(document.body));
  } else {
    translatePage(document.body);
  }
})();
