#!/usr/bin/env python3
"""Convert a sample of the SpamAssassin public corpus to antispam-eval JSONL.

The raw corpus stays outside git; the derived JSONL is intended for the local
lab only. The output matches the `{id,label,language,source,license,parts}`
record shape consumed by `antispam-eval`.
"""

from __future__ import annotations

import argparse
import email
import email.policy
import hashlib
import html
import io
import json
import re
from pathlib import Path

URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")
MAX_BODY_CHARS = 64 * 1024
MAX_RECEIVED = 16
MAX_URLS = 32
MAX_ATTACHMENTS = 16


def decode_part(part: email.message.Message) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def body_and_attachments(message: email.message.Message) -> tuple[str, bool, list[dict]]:
    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict] = []

    parts = message.walk() if message.is_multipart() else [message]
    for part in parts:
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            if len(attachments) < MAX_ATTACHMENTS:
                attachments.append(
                    {
                        "name": (filename or "attachment")[:512],
                        "media_type": part.get_content_type()[:255],
                        "size": len(payload),
                        "sha256": None,
                    }
                )
            continue
        content_type = part.get_content_type()
        if content_type == "text/plain":
            text_parts.append(decode_part(part))
        elif content_type == "text/html":
            html_parts.append(decode_part(part))

    if text_parts:
        body = "\n".join(text_parts)
        html_only = False
    else:
        body = "\n".join(html.unescape(TAG_RE.sub(" ", value)) for value in html_parts)
        html_only = bool(html_parts)
    return body[:MAX_BODY_CHARS], html_only, attachments[:MAX_ATTACHMENTS]


def urls_in(body: str) -> list[str]:
    found: list[str] = []
    for match in URL_RE.finditer(body):
        url = match.group(0).rstrip(".,;:!?)]}'\"")
        if url and url not in found:
            found.append(url[:2048])
        if len(found) >= MAX_URLS:
            break
    return found


def header_values(message: email.message.Message, name: str) -> list[str]:
    values = message.get_all(name, [])
    return [str(value)[:16 * 1024] for value in values]


def convert(path: Path, label: str, index: int, source: str, license_text: str) -> dict:
    raw = path.read_bytes()
    message = email.message_from_bytes(raw, policy=email.policy.default)
    body, html_only, attachments = body_and_attachments(message)
    from_values = header_values(message, "From")
    return_path = header_values(message, "Return-Path")
    reply_to = header_values(message, "Reply-To")
    received = header_values(message, "Received")[:MAX_RECEIVED]
    record = {
        "id": f"sa-{label}-{index:04d}",
        "label": label,
        "language": "en",
        "source": source,
        "license": license_text,
        "parts": {
            "helo": None,
            "peer_ip": None,
            "mail_from": return_path[0] if return_path else None,
            "rcpt_count": 1,
            "from": from_values,
            "return_path": return_path,
            "reply_to": reply_to,
            "subject": (header_values(message, "Subject") or [None])[0],
            "message_id": (header_values(message, "Message-ID") or [None])[0],
            "date": (header_values(message, "Date") or [None])[0],
            "received": received,
            "auth_results": [],
            "auth_results_trusted": False,
            "body_text": body,
            "urls": urls_in(body),
            "attachments": attachments,
            "html_only": html_only,
        },
    }
    record["sha256"] = hashlib.sha256(raw).hexdigest()
    return record


def sample(directory: Path, limit: int) -> list[Path]:
    # The public corpus ships a non-message `cmds` index file in every directory.
    files = sorted(
        path for path in directory.iterdir() if path.is_file() and path.name != "cmds"
    )
    return files[:limit]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ham-dir", type=Path, required=True)
    parser.add_argument("--spam-dir", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    records = []
    for index, path in enumerate(sample(args.ham_dir, args.limit), start=1):
        records.append(
            convert(
                path,
                "ham",
                index,
                "spamassassin-public-corpus-20030228",
                "public-domain",
            )
        )
    for index, path in enumerate(sample(args.spam_dir, args.limit), start=1):
        records.append(
            convert(
                path,
                "spam",
                index,
                "spamassassin-public-corpus-20030228",
                "public-domain",
            )
        )

    with io.open(args.output, "w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    bodies = [len(record["parts"]["body_text"]) for record in records]
    urls = [len(record["parts"]["urls"]) for record in records]
    attachments = [len(record["parts"]["attachments"]) for record in records]
    print(
        json.dumps(
            {
                "records": len(records),
                "ham": sum(1 for record in records if record["label"] == "ham"),
                "spam": sum(1 for record in records if record["label"] == "spam"),
                "body_max": max(bodies, default=0),
                "url_max": max(urls, default=0),
                "attachments_max": max(attachments, default=0),
                "output": str(args.output),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
