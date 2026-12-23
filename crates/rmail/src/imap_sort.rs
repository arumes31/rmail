//! SORT and THREAD (RFC 5256): base subject, sent date, sort keys, and the
//! ORDEREDSUBJECT and REFERENCES threading algorithms. Pure functions over
//! already-loaded header blocks; the IMAP session does the searching.
//!
//! Thread trees can be as deep as a reply chain is long, so every traversal
//! uses an explicit stack instead of recursion.

use std::cmp::Ordering;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SortKey {
    Arrival,
    Cc,
    Date,
    From,
    Size,
    Subject,
    To,
    /// `ANNOTATION entry value.priv|value.shared` (RFC 5257 4.9): the value
    /// at this index of [`SortItem::annotations`].
    Annotation(usize),
}

/// One searched message with every value SORT/THREAD compare.
#[derive(Debug, Clone)]
pub(crate) struct SortItem {
    /// Reported number (sequence number or UID).
    pub number: u32,
    /// Sequence number: the implicit last sort key.
    pub sequence: u32,
    arrival: i64,
    sent: i64,
    size: u64,
    subject: String,
    reply: bool,
    from: String,
    to: String,
    cc: String,
    message_id: Option<String>,
    references: Vec<String>,
    /// Annotation values of the ANNOTATION keys, lowercased ("" if unset).
    pub annotations: Vec<String>,
}

impl SortItem {
    pub(crate) fn new(
        number: u32,
        sequence: u32,
        header: &[u8],
        internal_date: &str,
        size: u64,
    ) -> Self {
        let fields = crate::mime::header_fields(header);
        let value = |name: &str| crate::mime::header(&fields, name);
        let arrival = crate::imap::parse_internal_date(internal_date)
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |since| {
                i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
            });
        let (subject, reply) = base_subject(value("subject").unwrap_or(""));
        let mut references: Vec<String> = value("references").map(message_ids).unwrap_or_default();
        if references.is_empty() {
            references = value("in-reply-to")
                .map(message_ids)
                .unwrap_or_default()
                .into_iter()
                .take(1)
                .collect();
        }
        Self {
            number,
            sequence,
            arrival,
            sent: value("date").and_then(sent_seconds).unwrap_or(arrival),
            size,
            subject,
            reply,
            from: first_mailbox(value("from")),
            to: first_mailbox(value("to")),
            cc: first_mailbox(value("cc")),
            message_id: value("message-id").and_then(|v| message_ids(v).into_iter().next()),
            references,
            annotations: Vec::new(),
        }
    }

    fn compare(&self, other: &Self, key: SortKey) -> Ordering {
        match key {
            // No value sorts as the empty string.
            SortKey::Annotation(index) => {
                let mine = self.annotations.get(index).map_or("", String::as_str);
                let theirs = other.annotations.get(index).map_or("", String::as_str);
                mine.cmp(theirs)
            }
            SortKey::Arrival => self.arrival.cmp(&other.arrival),
            SortKey::Cc => self.cc.cmp(&other.cc),
            SortKey::Date => self.sent.cmp(&other.sent),
            SortKey::From => self.from.cmp(&other.from),
            SortKey::Size => self.size.cmp(&other.size),
            SortKey::Subject => self.subject.cmp(&other.subject),
            SortKey::To => self.to.cmp(&other.to),
        }
    }

    fn by_date(&self, other: &Self) -> Ordering {
        self.sent
            .cmp(&other.sent)
            .then(self.sequence.cmp(&other.sequence))
    }
}

/// Whether the key needs the header block (not just size and arrival).
pub(crate) fn needs_header(key: SortKey) -> bool {
    !matches!(
        key,
        SortKey::Arrival | SortKey::Size | SortKey::Annotation(_)
    )
}

/// Order by `keys` (`true` = REVERSE), then by sequence number.
pub(crate) fn order(a: &SortItem, b: &SortItem, keys: &[(SortKey, bool)]) -> Ordering {
    keys.iter()
        .map(|&(key, reverse)| {
            let order = a.compare(b, key);
            if reverse { order.reverse() } else { order }
        })
        .find(|order| order.is_ne())
        .unwrap_or_else(|| a.sequence.cmp(&b.sequence))
}

/// Sort by `keys` (`true` = REVERSE), then by sequence number.
pub(crate) fn sort(items: &mut [SortItem], keys: &[(SortKey, bool)]) {
    items.sort_by(|a, b| order(a, b, keys));
}

/// RFC 5256 2.1 base subject (lowercased for comparison) and whether the
/// extraction removed a reply/forward marker.
pub(crate) fn base_subject(raw: &str) -> (String, bool) {
    // (1) decoded words; tabs, folds and runs of spaces become one space.
    let decoded = crate::mime::decode_words(raw);
    let mut text = String::with_capacity(decoded.len());
    for word in decoded
        .split([' ', '\t', '\r', '\n'])
        .filter(|w| !w.is_empty())
    {
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(word);
    }
    let mut reply = false;
    let mut s = text.as_str();
    loop {
        // (2) trailers: "(fwd)" and white space.
        loop {
            let trimmed = s.trim_end_matches(' ');
            let bytes = trimmed.as_bytes();
            if bytes.len() >= 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b"(fwd)") {
                s = &trimmed[..trimmed.len() - 5];
                reply = true;
            } else {
                s = trimmed;
                break;
            }
        }
        // (3)-(5) leaders and blobs.
        loop {
            let before = s.len();
            if let Some(rest) = s.strip_prefix(' ') {
                s = rest;
            } else if let Some(rest) = strip_refwd(s) {
                s = rest;
                reply = true;
            }
            if let Some(rest) = strip_blob(s)
                && rest.bytes().any(|b| b != b' ')
            {
                s = rest;
            }
            if s.len() == before {
                break;
            }
        }
        // (6) "[fwd: ...]".
        let bytes = s.as_bytes();
        if bytes.len() >= 6 && bytes[..5].eq_ignore_ascii_case(b"[fwd:") && s.ends_with(']') {
            s = &s[5..s.len() - 1];
            reply = true;
            continue;
        }
        break;
    }
    (s.to_lowercase(), reply)
}

/// `*subj-blob subj-refwd` at the start of `s`: the rest after it.
fn strip_refwd(s: &str) -> Option<&str> {
    let mut rest = s;
    while let Some(after) = strip_blob(rest) {
        rest = after;
    }
    let bytes = rest.as_bytes();
    let marker = if bytes.len() >= 3 && bytes[..3].eq_ignore_ascii_case(b"fwd") {
        3
    } else if bytes.len() >= 2
        && (bytes[..2].eq_ignore_ascii_case(b"re") || bytes[..2].eq_ignore_ascii_case(b"fw"))
    {
        2
    } else {
        return None;
    };
    let mut rest = rest[marker..].trim_start_matches(' ');
    if let Some(after) = strip_blob(rest) {
        rest = after;
    }
    rest.strip_prefix(':')
}

/// `"[" *BLOBCHAR "]" *WSP` at the start of `s`: the rest after it.
fn strip_blob(s: &str) -> Option<&str> {
    let inner = s.strip_prefix('[')?;
    let end = inner.find([']', '['])?;
    if inner.as_bytes()[end] != b']' {
        return None;
    }
    Some(inner[end + 1..].trim_start_matches(' '))
}

/// RFC 5256 2.2 sent date in seconds since the epoch (UTC), or `None` when
/// the Date header has no valid date. An invalid zone counts as UTC and an
/// invalid time as midnight.
pub(crate) fn sent_seconds(value: &str) -> Option<i64> {
    let value = value.split_once(',').map_or(value, |(_, rest)| rest);
    let mut parts = value.split_whitespace();
    let (day, month, year_str) = (parts.next()?, parts.next()?, parts.next()?);
    if !day.bytes().all(|b| b.is_ascii_digit()) || !year_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut year: i64 = year_str.parse().ok()?;
    // RFC 5322 4.3 obsolete two- and three-digit years.
    if year < 50 {
        year += 2000;
    } else if year < 1000 {
        year += 1900;
    }
    let days = crate::imap::search_day(&format!("{day}-{month}-{year}"))? - 719_468;
    let mut seconds = days * 86_400;
    if let Some(time) = parts.next() {
        let fields: Vec<i64> = time
            .split(':')
            .map_while(|p| {
                (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| p.parse().ok())
                    .flatten()
            })
            .collect();
        if let [h, m, ref rest @ ..] = fields[..]
            && (0..24).contains(&h)
            && (0..60).contains(&m)
            && rest.len() <= 1
            && rest.first().is_none_or(|s| (0..=60).contains(s))
        {
            seconds += h * 3600 + m * 60 + rest.first().copied().unwrap_or(0);
            if let Some(zone) = parts.next()
                && let Some(sign) = match zone.as_bytes().first() {
                    Some(b'+') => Some(1),
                    Some(b'-') => Some(-1),
                    _ => None,
                }
                && let Some(digits) = zone
                    .get(1..)
                    .filter(|z| z.len() == 4 && z.bytes().all(|b| b.is_ascii_digit()))
                && let Ok(zone) = digits.parse::<i64>()
                && zone % 100 < 60
            {
                seconds -= sign * ((zone / 100) * 3600 + (zone % 100) * 60);
            }
        }
    }
    Some(seconds)
}

/// IMAP addr-mailbox of the first address, lowercased (i;ascii-casemap).
fn first_mailbox(value: Option<&str>) -> String {
    let Some(value) = value else {
        return String::new();
    };
    for item in crate::imap_mime::split_addresses(value) {
        let item = item.trim();
        // "Group: a@b;" -> the first member.
        let item = match item.split_once(':') {
            Some((_, rest)) if !item.contains('<') || item.find(':') < item.find('<') => {
                rest.trim()
            }
            _ => item,
        };
        let address = match (item.rfind('<'), item.rfind('>')) {
            (Some(open), Some(close)) if open < close => &item[open + 1..close],
            _ => item,
        };
        let address = address.trim();
        if address.is_empty() {
            continue;
        }
        let mailbox = address.rsplit_once('@').map_or(address, |(m, _)| m);
        return mailbox.trim_matches('"').to_ascii_lowercase();
    }
    String::new()
}

/// Normalized `<id>` message IDs in a header value: comments skipped, the
/// local part unquoted, so `<"a"@b>` and `<a@b>` compare equal.
fn message_ids(value: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut depth = 0u32;
    let mut current: Option<String> = None;
    let mut quoted = false;
    for c in value.chars() {
        if let Some(id) = current.as_mut() {
            match c {
                '"' => quoted = !quoted,
                '\\' if quoted => {}
                '>' if !quoted => {
                    let id = std::mem::take(id);
                    current = None;
                    if !id.is_empty() && !id.contains(char::is_whitespace) && ids.len() < 1024 {
                        ids.push(id);
                    }
                }
                _ if id.len() < 998 => id.push(c),
                _ => {}
            }
            continue;
        }
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '<' if depth == 0 => {
                current = Some(String::new());
                quoted = false;
            }
            _ => {}
        }
    }
    ids
}

/// One THREAD tree node: a searched message (`item`) or a dummy.
struct Node {
    item: Option<usize>,
    parent: Option<usize>,
    children: Vec<usize>,
}

/// ORDEREDSUBJECT: threads of equal base subject, the first message (by sent
/// date) the parent of every other one.
pub(crate) fn thread_ordered_subject(items: &[SortItem]) -> String {
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by(|&a, &b| {
        items[a]
            .subject
            .cmp(&items[b].subject)
            .then(items[a].by_date(&items[b]))
    });
    let mut threads: Vec<Vec<usize>> = Vec::new();
    for index in order {
        match threads.last_mut() {
            Some(thread) if items[thread[0]].subject == items[index].subject => {
                thread.push(index);
            }
            _ => threads.push(vec![index]),
        }
    }
    threads.sort_by(|a, b| items[a[0]].by_date(&items[b[0]]));
    let mut out = String::new();
    for thread in threads {
        out.push('(');
        out.push_str(&items[thread[0]].number.to_string());
        match &thread[1..] {
            [] => {}
            [only] => {
                out.push(' ');
                out.push_str(&items[*only].number.to_string());
            }
            children => {
                out.push(' ');
                for child in children {
                    out.push('(');
                    out.push_str(&items[*child].number.to_string());
                    out.push(')');
                }
            }
        }
        out.push(')');
    }
    out
}

/// REFERENCES threading (RFC 5256 steps 1-6).
pub(crate) fn thread_references(items: &[SortItem]) -> String {
    let mut nodes: Vec<Node> = Vec::with_capacity(items.len());
    let mut ids: HashMap<String, usize> = HashMap::new();
    let new_node = |nodes: &mut Vec<Node>, item: Option<usize>| {
        nodes.push(Node {
            item,
            parent: None,
            children: Vec::new(),
        });
        nodes.len() - 1
    };
    // Message nodes in sequence order; a missing or duplicate ID gets none.
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by_key(|&i| items[i].sequence);
    let mut message_node = vec![0usize; items.len()];
    for &index in &order {
        let id = items[index].message_id.clone();
        let node = match id.as_ref().and_then(|id| ids.get(id).copied()) {
            // A dummy made by an earlier reference becomes this message.
            Some(existing) if nodes[existing].item.is_none() => {
                nodes[existing].item = Some(index);
                existing
            }
            Some(_) => new_node(&mut nodes, Some(index)),
            None => {
                let node = new_node(&mut nodes, Some(index));
                if let Some(id) = id {
                    ids.insert(id, node);
                }
                node
            }
        };
        message_node[index] = node;
    }
    // Step 1: link references, then the message under its last reference.
    for &index in &order {
        let mut previous: Option<usize> = None;
        for reference in &items[index].references {
            let node = match ids.get(reference) {
                Some(&node) => node,
                None => {
                    let node = new_node(&mut nodes, None);
                    ids.insert(reference.clone(), node);
                    node
                }
            };
            if let Some(parent) = previous
                && nodes[node].parent.is_none()
                && !would_loop(&nodes, parent, node)
            {
                link(&mut nodes, parent, node);
            }
            previous = Some(node);
        }
        let current = message_node[index];
        if let Some(old) = nodes[current].parent.take()
            && let Some(pos) = nodes[old].children.iter().position(|&c| c == current)
        {
            nodes[old].children.swap_remove(pos);
        }
        if let Some(parent) = previous
            && !would_loop(&nodes, parent, current)
        {
            link(&mut nodes, parent, current);
        }
    }
    // Step 2: the root set.
    let roots: Vec<usize> = (0..nodes.len())
        .filter(|&n| nodes[n].parent.is_none())
        .collect();
    // Step 3: prune dummies, children before parents.
    let mut roots = prune(&mut nodes, roots);
    // Step 4: sort the root set by sent date.
    for &root in &roots {
        if nodes[root].item.is_none() {
            sort_siblings(&mut nodes, items, root);
        }
    }
    sort_list(&nodes, items, &mut roots);
    // Step 5: gather threads of the same base subject.
    let thread_subject = |nodes: &[Node], node: usize| -> Option<usize> {
        match nodes[node].item {
            Some(item) => Some(item),
            None => nodes[node].children.first().and_then(|&c| nodes[c].item),
        }
    };
    let mut table: HashMap<&str, usize> = HashMap::new();
    for &root in &roots {
        let Some(item) = thread_subject(&nodes, root) else {
            continue;
        };
        let subject = items[item].subject.as_str();
        if subject.is_empty() {
            continue;
        }
        match table.get(subject) {
            None => {
                table.insert(subject, root);
            }
            Some(&held) => {
                let held_dummy = nodes[held].item.is_none();
                let held_reply = nodes[held].item.is_some_and(|i| items[i].reply);
                let current_reply = nodes[root].item.is_some_and(|i| items[i].reply);
                if !held_dummy && (nodes[root].item.is_none() || (held_reply && !current_reply)) {
                    table.insert(subject, root);
                }
            }
        }
    }
    let mut merged: Vec<usize> = Vec::with_capacity(roots.len());
    let mut slot: HashMap<usize, usize> = HashMap::new();
    for root in roots {
        let subject = thread_subject(&nodes, root)
            .map(|item| items[item].subject.as_str())
            .filter(|s| !s.is_empty());
        let Some(subject) = subject else {
            merged.push(root);
            continue;
        };
        let held = table[subject];
        if held == root {
            slot.insert(root, merged.len());
            merged.push(root);
            continue;
        }
        let held_dummy = nodes[held].item.is_none();
        let current_dummy = nodes[root].item.is_none();
        let current_reply = nodes[root].item.is_some_and(|i| items[i].reply);
        let held_reply = nodes[held].item.is_some_and(|i| items[i].reply);
        if held_dummy && current_dummy {
            let children = std::mem::take(&mut nodes[root].children);
            for child in children {
                nodes[child].parent = None;
                link(&mut nodes, held, child);
            }
        } else if held_dummy || (current_reply && !held_reply) {
            link(&mut nodes, held, root);
        } else {
            let dummy = new_node(&mut nodes, None);
            link(&mut nodes, dummy, held);
            link(&mut nodes, dummy, root);
            table.insert(subject, dummy);
            // The held thread may come later in the root set; it is placed
            // where it was first seen, which is where the dummy goes.
            match slot.remove(&held) {
                Some(at) => {
                    merged[at] = dummy;
                    slot.insert(dummy, at);
                }
                None => {
                    slot.insert(dummy, merged.len());
                    merged.push(dummy);
                }
            }
        }
    }
    // A held thread placed later than a merge is not a root any more.
    merged.retain(|&n| nodes[n].parent.is_none());
    merged.dedup();
    // Step 6: sort every set of siblings, deepest first.
    for &root in &merged {
        sort_siblings(&mut nodes, items, root);
    }
    sort_list(&nodes, items, &mut merged);
    render(&nodes, items, &merged)
}

fn link(nodes: &mut [Node], parent: usize, child: usize) {
    nodes[child].parent = Some(parent);
    nodes[parent].children.push(child);
}

/// Whether making `parent` the parent of `child` would create a loop.
fn would_loop(nodes: &[Node], parent: usize, child: usize) -> bool {
    // Only a node with children can be an ancestor: keeps reply chains linear.
    if nodes[child].children.is_empty() {
        return parent == child;
    }
    let mut at = Some(parent);
    while let Some(node) = at {
        if node == child {
            return true;
        }
        at = nodes[node].parent;
    }
    false
}

/// Nodes of the tree under `root` (inclusive), parents before children.
fn preorder(nodes: &[Node], root: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        out.push(node);
        stack.extend(nodes[node].children.iter().copied());
    }
    out
}

/// Step 3: drop childless dummies, splice other dummies' children into their
/// place, except a root-level dummy with more than one child.
fn prune(nodes: &mut [Node], roots: Vec<usize>) -> Vec<usize> {
    let mut all = Vec::new();
    for &root in &roots {
        all.extend(preorder(nodes, root));
    }
    // Children before parents: a promoted child is already pruned.
    for &node in all.iter().rev() {
        let children = std::mem::take(&mut nodes[node].children);
        let mut kept = Vec::with_capacity(children.len());
        for child in children {
            splice(nodes, child, node, false, &mut kept);
        }
        nodes[node].children = kept;
    }
    let mut kept = Vec::with_capacity(roots.len());
    for root in roots {
        splice(nodes, root, usize::MAX, true, &mut kept);
    }
    kept
}

fn splice(nodes: &mut [Node], child: usize, parent: usize, root: bool, kept: &mut Vec<usize>) {
    if nodes[child].item.is_some() {
        kept.push(child);
        return;
    }
    let grandchildren = nodes[child].children.len();
    if grandchildren == 0 {
        return;
    }
    if root && grandchildren > 1 {
        kept.push(child);
        return;
    }
    let grandchildren = std::mem::take(&mut nodes[child].children);
    for grandchild in grandchildren {
        nodes[grandchild].parent = (!root).then_some(parent);
        kept.push(grandchild);
    }
}

/// The message a node sorts by: itself, or a dummy's first child.
fn sort_item(nodes: &[Node], node: usize) -> Option<usize> {
    let mut at = node;
    loop {
        if let Some(item) = nodes[at].item {
            return Some(item);
        }
        at = *nodes[at].children.first()?;
    }
}

fn sort_list(nodes: &[Node], items: &[SortItem], list: &mut [usize]) {
    list.sort_by(|&a, &b| match (sort_item(nodes, a), sort_item(nodes, b)) {
        (Some(a), Some(b)) => items[a].by_date(&items[b]),
        (a, b) => a.is_some().cmp(&b.is_some()),
    });
}

/// Sort the children of every node under `root`, deepest sets first.
fn sort_siblings(nodes: &mut [Node], items: &[SortItem], root: usize) {
    for node in preorder(nodes, root).into_iter().rev() {
        let mut children = std::mem::take(&mut nodes[node].children);
        sort_list(nodes, items, &mut children);
        nodes[node].children = children;
    }
}

/// `(a b (c)(d))` thread lists; a dummy renders only its children.
fn render(nodes: &[Node], items: &[SortItem], roots: &[usize]) -> String {
    enum Step {
        Open(usize),
        Text(&'static str),
    }
    let mut out = String::new();
    let mut stack: Vec<Step> = Vec::new();
    for &root in roots.iter().rev() {
        stack.push(Step::Text(")"));
        stack.push(Step::Open(root));
        stack.push(Step::Text("("));
    }
    while let Some(step) = stack.pop() {
        let node = match step {
            Step::Text(text) => {
                out.push_str(text);
                continue;
            }
            Step::Open(node) => node,
        };
        let children = &nodes[node].children;
        let has_item = if let Some(item) = nodes[node].item {
            out.push_str(&items[item].number.to_string());
            true
        } else {
            false
        };
        match children.as_slice() {
            [] => {}
            [only] => {
                if has_item {
                    out.push(' ');
                }
                stack.push(Step::Open(*only));
            }
            many => {
                if has_item {
                    out.push(' ');
                }
                for &child in many.iter().rev() {
                    stack.push(Step::Text(")"));
                    stack.push(Step::Open(child));
                    stack.push(Step::Text("("));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(number: u32, header: &str, date: &str) -> SortItem {
        SortItem::new(number, number, header.as_bytes(), date, 100)
    }

    #[test]
    fn base_subject_strips_reply_markers_blobs_and_forward_wrappers() {
        assert_eq!(base_subject("Re: Hello"), ("hello".into(), true));
        assert_eq!(
            base_subject("RE: [list] Re: Hello (fwd)"),
            ("hello".into(), true)
        );
        assert_eq!(base_subject("[fwd: Re: Lunch]"), ("lunch".into(), true));
        assert_eq!(
            base_subject("Fwd:  Plans   for\tnow"),
            ("plans for now".into(), true)
        );
        assert_eq!(base_subject("[only blob]"), ("[only blob]".into(), false));
        assert_eq!(base_subject("Plain"), ("plain".into(), false));
        assert_eq!(
            base_subject("=?UTF-8?Q?Re=3A_Gr=C3=BC=C3=9Fe?="),
            ("grüße".into(), true)
        );
        assert_eq!(base_subject(""), (String::new(), false));
    }

    #[test]
    fn sent_date_is_normalized_to_utc() {
        let a = sent_seconds("Sun, 31 Dec 2000 16:01:33 -0800").unwrap();
        let b = sent_seconds("1 Jan 2001 00:01:33 +0000").unwrap();
        assert_eq!(a, b);
        assert_eq!(sent_seconds("1 Jan 70 00:00:00 +0000"), Some(0));
        assert!(sent_seconds("garbage").is_none());
        // Invalid time counts as midnight.
        assert_eq!(sent_seconds("2 Jan 1970 99:00 +0000"), Some(86_400));
    }

    #[test]
    fn sort_orders_by_keys_with_reverse_and_sequence_tie_break() {
        let mut items = vec![
            item(
                1,
                "Subject: b\r\nFrom: Zed <z@x>\r\n",
                "01-Jan-2020 00:00:00 +0000",
            ),
            item(
                2,
                "Subject: Re: a\r\nFrom: amy@x\r\n",
                "02-Jan-2020 00:00:00 +0000",
            ),
            item(
                3,
                "Subject: a\r\nFrom: \"Bob\" <bob@x>\r\n",
                "03-Jan-2020 00:00:00 +0000",
            ),
        ];
        sort(&mut items, &[(SortKey::Subject, false)]);
        assert_eq!(
            items.iter().map(|i| i.number).collect::<Vec<_>>(),
            [2, 3, 1]
        );
        sort(&mut items, &[(SortKey::From, true)]);
        assert_eq!(
            items.iter().map(|i| i.number).collect::<Vec<_>>(),
            [1, 3, 2]
        );
        sort(&mut items, &[(SortKey::Arrival, true)]);
        assert_eq!(
            items.iter().map(|i| i.number).collect::<Vec<_>>(),
            [3, 2, 1]
        );
        sort(&mut items, &[(SortKey::Size, false)]);
        assert_eq!(
            items.iter().map(|i| i.number).collect::<Vec<_>>(),
            [1, 2, 3]
        );
    }

    #[test]
    fn ordered_subject_threads_by_subject_then_date() {
        let d = |day: u32| format!("0{day}-Jan-2020 00:00:00 +0000");
        let items = vec![
            item(1, "Subject: x\r\n", &d(1)),
            item(2, "Subject: y\r\n", &d(2)),
            item(3, "Subject: Re: x\r\n", &d(3)),
            item(4, "Subject: Re: x\r\n", &d(4)),
            item(5, "Subject: Re: y\r\n", &d(5)),
        ];
        assert_eq!(thread_ordered_subject(&items), "(1 (3)(4))(2 5)");
    }

    #[test]
    fn references_threads_replies_dummies_and_subjects() {
        let d = |day: u32| format!("0{day}-Jan-2020 00:00:00 +0000");
        let items = vec![
            item(1, "Message-ID: <a@x>\r\nSubject: hi\r\n", &d(1)),
            item(
                2,
                "Message-ID: <b@x>\r\nReferences: <a@x>\r\nSubject: Re: hi\r\n",
                &d(2),
            ),
            item(
                3,
                "Message-ID: <c@x>\r\nIn-Reply-To: <\"b\"@x>\r\nSubject: Re: hi\r\n",
                &d(3),
            ),
            item(
                4,
                "Message-ID: <d@x>\r\nReferences: <a@x> <b@x>\r\nSubject: Re: hi\r\n",
                &d(4),
            ),
            // Two replies to a message not in the result: a dummy root.
            item(
                5,
                "Message-ID: <e@x>\r\nReferences: <gone@x>\r\nSubject: Re: q\r\n",
                &d(5),
            ),
            item(
                6,
                "Message-ID: <f@x>\r\nReferences: <gone@x>\r\nSubject: Re: q\r\n",
                &d(6),
            ),
            // Same subject, no references: merged under the original.
            item(7, "Message-ID: <g@x>\r\nSubject: Re: other\r\n", &d(7)),
            item(8, "Message-ID: <h@x>\r\nSubject: other\r\n", &d(8)),
        ];
        assert_eq!(thread_references(&items), "(1 2 (3)(4))((5)(6))(8 7)");
    }

    #[test]
    fn references_handle_loops_duplicates_and_deep_chains() {
        let d = "01-Jan-2020 00:00:00 +0000";
        let looped = vec![
            item(1, "Message-ID: <a@x>\r\nReferences: <b@x>\r\n", d),
            item(2, "Message-ID: <b@x>\r\nReferences: <a@x>\r\n", d),
            item(3, "Message-ID: <a@x>\r\n", d),
        ];
        let out = thread_references(&looped);
        for n in ["1", "2", "3"] {
            assert!(out.contains(n), "{out}");
        }
        // A 50,000-message reply chain must not overflow the stack.
        let chain: Vec<SortItem> = (1..=50_000u32)
            .map(|n| {
                let refs = if n > 1 {
                    format!("References: <{}@x>\r\n", n - 1)
                } else {
                    String::new()
                };
                item(n, &format!("Message-ID: <{n}@x>\r\n{refs}"), d)
            })
            .collect();
        let out = thread_references(&chain);
        assert!(out.starts_with("(1 2 3 "));
        assert!(out.ends_with(" 50000)"));
    }
}
