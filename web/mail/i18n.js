// Webmail interface language: English text is the key, German a table of
// translations. A string without a translation stays English, so screens can
// be translated one at a time. t("{count} selected", { count: 3 }).
(() => {
  "use strict";

  const LANG_KEY = "rmail.web.lang";

  const DE = {
    // Page frame (index.html)
    "Account manager": "Konto",
    Admin: "Verwaltung",
    "App launcher": "App-Auswahl",
    Archive: "Archivieren",
    Calendar: "Kalender",
    "Clear search": "Suche löschen",
    "Clear selection": "Auswahl aufheben",
    Contacts: "Kontakte",
    Conversations: "Unterhaltungen",
    Delegated: "Delegiert",
    Delete: "Löschen",
    Filter: "Filter",
    Flag: "Markieren",
    Folders: "Ordner",
    Forward: "Weiterleiten",
    Help: "Hilfe",
    Mail: "E-Mail",
    "Mark as read": "Als gelesen markieren",
    "Mark as unread": "Als ungelesen markieren",
    "Message commands": "Nachrichtenbefehle",
    "Message list": "Nachrichtenliste",
    Messages: "Nachrichten",
    "More actions": "Weitere Aktionen",
    "More list options": "Weitere Listenoptionen",
    "Move to": "Verschieben nach",
    "Move to folder": "In Ordner verschieben",
    New: "Neu",
    "New folder": "Neuer Ordner",
    "Not signed in": "Nicht angemeldet",
    Notifications: "Benachrichtigungen",
    "Reading pane": "Lesebereich",
    Reply: "Antworten",
    "Reply all": "Allen antworten",
    "Search in:": "Suchen in:",
    "Search mail and contacts": "E-Mails und Kontakte durchsuchen",
    "Select an item to read": "Wählen Sie ein Element zum Lesen aus",
    Settings: "Einstellungen",
    "Sign in to see your mail": "Melden Sie sich an, um Ihre E-Mails zu sehen",
    "Skip to message list": "Zur Nachrichtenliste springen",
    Sort: "Sortieren",
    "Sort messages": "Nachrichten sortieren",
    Tasks: "Aufgaben",
    "This folder": "Dieser Ordner",
    "To Do": "To Do",
    Unread: "Ungelesen",
    // Search
    "All folders": "Alle Ordner",
    "{count} found": "{count} gefunden",
    "{count} found in all folders": "{count} in allen Ordnern gefunden",
    " (search stopped early: too much mail)": " (Suche vorzeitig beendet: zu viele E-Mails)",
    "Advanced search": "Erweiterte Suche",
    "Other results": "Weitere Ergebnisse",
    "Match in attachment": "Treffer im Anhang",
    From: "Von",
    To: "An",
    Subject: "Betreff",
    "Has words": "Enthält Wörter",
    "Date from": "Datum von",
    "Date to": "Datum bis",
    "Has attachment": "Mit Anhang",
    "Unread only": "Nur ungelesene",
    "Flagged only": "Nur markierte",
    Search: "Suchen",
    Events: "Termine",
    "(no title)": "(ohne Titel)",
    "Or type operators in the box: from: to: subject: body: has:attachment is:unread is:flagged after: before: (YYYY-MM-DD) and \"phrases\". Dates are the day the mail arrived. Text attachments are searched too, PDFs are not.":
      "Oder Operatoren ins Suchfeld eingeben: from: to: subject: body: has:attachment is:unread is:flagged after: before: (JJJJ-MM-TT) und \"Wortgruppen\". Datum ist der Eingangstag der E-Mail. Textanhänge werden mit durchsucht, PDFs nicht.",
    "Find a folder": "Ordner suchen",
    "No other folders": "Keine weiteren Ordner",
    // Message menu and bulk selection
    "Clear flag": "Markierung entfernen",
    "Move to Junk": "In Junk verschieben",
    "Not junk": "Kein Junk",
    "Copy to folder": "In Ordner kopieren",
    "Create rule…": "Regel erstellen…",
    "{count} selected": "{count} ausgewählt",
    "{count} selected ({messages} messages)": "{count} ausgewählt ({messages} Nachrichten)",
    "The commands above act on all of them, or drag them onto a folder. Ctrl+click or Shift+click changes the selection, Ctrl+A selects all, Esc clears it.":
      "Die Befehle oben wirken auf alle, oder ziehen Sie sie auf einen Ordner. Strg+Klick oder Umschalt+Klick ändert die Auswahl, Strg+A wählt alle aus, Esc hebt sie auf.",
    "Moved to {folder}.": "Nach {folder} verschoben.",
    "Copied to {folder}.": "Nach {folder} kopiert.",
    "Moved 1 message to {folder}.": "1 Nachricht nach {folder} verschoben.",
    "Moved {count} messages to {folder}.": "{count} Nachrichten nach {folder} verschoben.",
    "Move 1 message": "1 Nachricht verschieben",
    "Move {count} messages": "{count} Nachrichten verschieben",
    "Deleted.": "Gelöscht.",
    "Archived.": "Archiviert.",
    "Moved to Inbox.": "In den Posteingang verschoben.",
    "Moved to Junk.": "Nach Junk verschoben.",
    Select: "Auswählen",
    "Select message": "Nachricht auswählen",
    // Reading pane
    Unsubscribe: "Abbestellen",
    Print: "Drucken",
    Verified: "Bestätigt",
    "Not verified": "Nicht bestätigt",
    Unchecked: "Nicht geprüft",
    "No sender check from our mail server for this message.": "Für diese Nachricht liegt keine Absenderprüfung unseres Mailservers vor.",
    "The sender's name shows {named}, but the message comes from {address}.":
      "Der Absendername zeigt {named}, die Nachricht kommt aber von {address}.",
    "The sender's domain {domain} uses international characters that can imitate another domain.":
      "Die Absenderdomain {domain} verwendet internationale Zeichen, die eine andere Domain nachahmen können.",
    Preview: "Vorschau",
    Close: "Schließen",
    "Message source": "Nachrichtenquelltext",
    "View source": "Quelltext anzeigen",
    "Download (.eml)": "Herunterladen (.eml)",
    "This message has no usable unsubscribe link.": "Diese Nachricht hat keinen verwendbaren Abbestell-Link.",
    // Settings: language
    Appearance: "Darstellung",
    Language: "Sprache",
    Automatic: "Automatisch",
    Theme: "Design",
    System: "System",
    Light: "Hell",
    Dark: "Dunkel",
    Inbox: "Posteingang",
    // Pins, labels, folder styles
    Pin: "Anheften",
    Unpin: "Nicht mehr anheften",
    Pinned: "Angeheftet",
    Label: "Kategorie",
    Labels: "Kategorien",
    "No labels yet": "Noch keine Kategorien",
    "New label…": "Neue Kategorie…",
    "Manage labels…": "Kategorien verwalten…",
    "New label": "Neue Kategorie",
    Add: "Hinzufügen",
    "A label is one word (no spaces) of up to 64 characters and does not start with $.":
      "Eine Kategorie ist ein Wort (ohne Leerzeichen) mit höchstens 64 Zeichen und beginnt nicht mit $.",
    "No labels yet. Use “New label…” in the Label menu of a message.":
      "Noch keine Kategorien. Verwenden Sie „Neue Kategorie…“ im Menü „Kategorie“ einer Nachricht.",
    "Colour of {name}": "Farbe von {name}",
    Remove: "Entfernen",
    Save: "Speichern",
    Default: "Standard",
    Colour: "Farbe",
    Icon: "Symbol",
    "Colour and icon…": "Farbe und Symbol…",
    "Colour and icon of {folder}": "Farbe und Symbol von {folder}",
    Red: "Rot",
    Orange: "Orange",
    Yellow: "Gelb",
    Green: "Grün",
    Teal: "Türkis",
    Blue: "Blau",
    Purple: "Lila",
    Grey: "Grau",
    Folder: "Ordner",
    Star: "Stern",
    Work: "Arbeit",
    Home: "Zuhause",
    People: "Personen",
    Travel: "Reisen",
    Tag: "Etikett",
    Lock: "Schloss",
    Bookmarks: "Lesezeichen",
    "Archive folder": "Archivordner",
    Expand: "Aufklappen",
    Collapse: "Zuklappen",
    // Compose: rich text, autosave, send later, attachments, suggestions
    "Ask before replying to all of a mailing list or more than 10 people": "Nachfragen, bevor ich allen in einer Mailingliste oder mehr als 10 Personen antworte",
    "Attachments can be at most 35 MB in total.": "Anlagen dürfen zusammen höchstens 35 MB groß sein.",
    "Attachments:": "Anlagen:",
    "Bold (Ctrl+B)": "Fett (Strg+B)",
    "Bulleted list": "Aufzählung",
    "Cancel sending": "Senden abbrechen",
    "Choose a time within the next 30 days.": "Wählen Sie einen Zeitpunkt innerhalb der nächsten 30 Tage.",
    "Clear formatting": "Formatierung entfernen",
    Discard: "Verwerfen",
    "Draft discarded.": "Entwurf verworfen.",
    "Drop files to attach": "Dateien zum Anhängen hier ablegen",
    "Edit draft": "Entwurf bearbeiten",
    Formatting: "Formatierung",
    Insert: "Einfügen",
    "Italic (Ctrl+I)": "Kursiv (Strg+I)",
    Link: "Link",
    "Link address": "Linkadresse",
    "Monday 8:00": "Montag 8:00",
    "No scheduled messages.": "Keine geplanten Nachrichten.",
    "Not sent. The message is back in Drafts.": "Nicht gesendet. Die Nachricht liegt wieder in den Entwürfen.",
    "Numbered list": "Nummerierte Liste",
    "Pick date and time…": "Datum und Uhrzeit wählen…",
    "Plain text": "Nur Text",
    Quote: "Zitat",
    "Remove {name}": "{name} entfernen",
    "Reply to all?": "Allen antworten?",
    "Save and close": "Speichern und schließen",
    "Saved {time}": "Gespeichert {time}",
    Schedule: "Planen",
    "Scheduled for {time}.": "Geplant für {time}.",
    "Scheduled messages": "Geplante Nachrichten",
    "Send anyway": "Trotzdem senden",
    "Send later": "Später senden",
    Suggestions: "Vorschläge",
    "Tomorrow 8:00": "Morgen 8:00",
    "Underline (Ctrl+U)": "Unterstrichen (Strg+U)",
    "Use an http, https or mailto address.": "Verwenden Sie eine http-, https- oder mailto-Adresse.",
    Writing: "Verfassen",
    "You are replying to a mailing list.": "Sie antworten an eine Mailingliste.",
    "You are replying to {count} people.": "Sie antworten an {count} Personen.",
    // Message list: quick filters, jump to date, undo, panes
    "Show:": "Anzeigen:",
    All: "Alle",
    Flagged: "Markiert",
    "With attachments": "Mit Anlagen",
    "From contacts": "Von Kontakten",
    "Jump to date…": "Zu Datum springen…",
    "Jump to date": "Zu Datum springen",
    Go: "Los",
    "No message on or before that date in the newest {count}.": "Keine Nachricht an oder vor diesem Datum unter den neuesten {count}.",
    "No message on or before that date.": "Keine Nachricht an oder vor diesem Datum.",
    Undo: "Rückgängig",
    "Undone.": "Rückgängig gemacht.",
    "Resize folder pane": "Ordnerbereich anpassen",
    "Resize message list": "Nachrichtenliste anpassen",
    // Shared mailboxes
    Mailbox: "Postfach",
    "My mailbox": "Mein Postfach",
    "Shared mailbox {address}, read-only": "Freigegebenes Postfach {address}, nur lesbar",
    "Close the message you are writing first.": "Schließen Sie zuerst die Nachricht, die Sie schreiben.",
    "Switch to your own mailbox to write mail.": "Wechseln Sie zum eigenen Postfach, um Mail zu schreiben.",
    // Message to task, block sender, new senders, invitation conflicts
    "Create task…": "Aufgabe erstellen…",
    "Create task": "Aufgabe erstellen",
    "(no subject)": "(kein Betreff)",
    Title: "Titel",
    "Due date": "Fälligkeitsdatum",
    Create: "Erstellen",
    "From {sender}": "Von {sender}",
    "Task created.": "Aufgabe erstellt.",
    "Open message": "Nachricht öffnen",
    "The folder {folder} no longer exists.": "Der Ordner {folder} existiert nicht mehr.",
    "Block sender": "Absender blockieren",
    Block: "Blockieren",
    "Blocked {address}.": "{address} blockiert.",
    "Your filters are a hand-written Sieve script, which blocking would replace. Add the block to the script in Settings instead.":
      "Ihre Filter sind ein selbst geschriebenes Sieve-Skript, das durch das Blockieren ersetzt würde. Ergänzen Sie die Sperre stattdessen im Skript in den Einstellungen.",
    "You already have 50 rules, the most allowed. Remove one in Settings first.":
      "Sie haben bereits 50 Regeln, das Maximum. Entfernen Sie zuerst eine in den Einstellungen.",
    "Mail from {address} will be deleted when it arrives, and this message moves to Junk. To unblock, remove the rule in Settings.":
      "E-Mails von {address} werden beim Eingang gelöscht, und diese Nachricht wird nach Junk verschoben. Zum Entsperren entfernen Sie die Regel in den Einstellungen.",
    "Also move every message from {address} in this folder to Junk": "Auch alle Nachrichten von {address} in diesem Ordner nach Junk verschieben",
    "First message from this sender.": "Erste Nachricht von diesem Absender.",
    "Conflicts with: {events}": "Überschneidet sich mit: {events}",
    "and {count} more": "und {count} weitere",
  };

  // Names of the standard top-level folders (the folder "Archive" is a noun,
  // the toolbar's "Archive" a verb, so folders get their own table).
  const DE_FOLDERS = { INBOX: "Posteingang", Sent: "Gesendet", Drafts: "Entwürfe", Trash: "Papierkorb", Junk: "Junk", Archive: "Archiv" };

  const TABLES = { de: DE };
  const FOLDERS = { de: DE_FOLDERS };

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

  const lang = language();
  const table = TABLES[lang] || {};
  const folders = FOLDERS[lang] || {};

  // A top-level folder's shown name ("INBOX" is "Inbox" in English).
  function folderName(name) {
    const known = Object.keys(folders).find((key) => key.toLowerCase() === name.toLowerCase());
    if (known) return folders[known];
    return name.toUpperCase() === "INBOX" ? "Inbox" : name;
  }

  function t(text, vars) {
    let out = Object.prototype.hasOwnProperty.call(table, text) ? table[text] : text;
    if (vars) out = out.replace(/\{(\w+)\}/g, (all, name) => (name in vars ? String(vars[name]) : all));
    return out;
  }

  // The static page: text nodes and labels that match a key exactly.
  function translatePage(root) {
    if (lang === "en") return;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const text = node.nodeValue.trim();
      if (text && Object.prototype.hasOwnProperty.call(table, text)) node.nodeValue = node.nodeValue.replace(text, table[text]);
    }
    for (const element of root.querySelectorAll("[title], [aria-label], [placeholder]")) {
      for (const name of ["title", "aria-label", "placeholder"]) {
        const value = element.getAttribute(name);
        if (value && Object.prototype.hasOwnProperty.call(table, value)) element.setAttribute(name, table[value]);
      }
    }
  }

  function setLanguage(value) {
    try {
      if (value) localStorage.setItem(LANG_KEY, value);
      else localStorage.removeItem(LANG_KEY);
    } catch {
      // Private mode: the choice lasts for this page only.
    }
  }

  document.documentElement.lang = lang;
  window.RmailI18n = { t, folderName, lang, setLanguage, chosen: stored, translatePage };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => translatePage(document.body));
  } else {
    translatePage(document.body);
  }
})();
