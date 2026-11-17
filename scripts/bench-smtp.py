#!/usr/bin/env python3
"""SMTP throughput baseline for a lab instance (standard library only).

Sends N small messages over C parallel connections and prints messages per
second plus p50/p95 time per message. Point it at a lab or rehearsal instance,
never at a production server, and disable outbound delivery on the target
(--to must be a reserved test domain unless --i-know-this-is-real is given).

  python3 scripts/bench-smtp.py --host 127.0.0.1 --port 25 \
      --to alice@example.test --count 500 --concurrency 8
  # authenticated submission:
  python3 scripts/bench-smtp.py --port 587 --starttls --user a@example.test \
      --password-file pw.txt --to b@example.test
"""
import argparse
import smtplib
import ssl
import statistics
import threading
import time
from email.message import EmailMessage


TEST_DOMAINS = ("test", "example", "invalid", "localhost",
                "example.com", "example.net", "example.org")


def is_test_domain(address):
    domain = address.rpartition("@")[2].strip().rstrip(".>").lower()
    return any(domain == d or domain.endswith("." + d) for d in TEST_DOMAINS)


assert is_test_domain("a@b.example.test") and is_test_domain("a@localhost")
assert not is_test_domain("a@gmail.com") and not is_test_domain("a@notexample.com")


def worker(args, per_conn, password, timings, errors, lock):
    context = ssl.create_default_context()
    if args.insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    try:
        with smtplib.SMTP(args.host, args.port, timeout=60) as smtp:
            smtp.ehlo("bench.example.test")
            if args.starttls:
                smtp.starttls(context=context)
                smtp.ehlo("bench.example.test")
            if args.user:
                smtp.login(args.user, password)
            for n in range(per_conn):
                msg = EmailMessage()
                msg["From"] = args.sender
                msg["To"] = args.to
                msg["Subject"] = f"bench {n}"
                msg["Message-ID"] = f"<bench-{time.time_ns()}-{n}@bench.example.test>"
                msg.set_content("x" * args.size)
                started = time.perf_counter()
                try:
                    smtp.send_message(msg)
                    with lock:
                        timings.append(time.perf_counter() - started)
                except (OSError, smtplib.SMTPException) as error:
                    with lock:
                        errors.append(str(error)[:120])
    except (OSError, smtplib.SMTPException) as error:
        with lock:
            errors.append(f"connection: {str(error)[:120]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=25)
    parser.add_argument("--to", required=True)
    parser.add_argument("--sender", default="bench@example.test")
    parser.add_argument("--count", type=int, default=200)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--size", type=int, default=2000, help="body bytes")
    parser.add_argument("--starttls", action="store_true")
    parser.add_argument("--insecure", action="store_true", help="skip certificate checks (lab only)")
    parser.add_argument("--user")
    parser.add_argument("--password-file")
    parser.add_argument("--i-know-this-is-real", action="store_true",
                        help="allow a --to outside the reserved test domains")
    args = parser.parse_args()
    if not args.i_know_this_is_real and not is_test_domain(args.to):
        parser.error(f"refusing --to {args.to}: not a reserved test domain "
                     "(.test, .example, .invalid, localhost, example.com/net/org)")
    password = open(args.password_file).read().strip() if args.password_file else ""

    # Spread the remainder so the connections send exactly --count messages.
    shares = [args.count // args.concurrency + (i < args.count % args.concurrency)
              for i in range(args.concurrency)]
    timings, errors, lock = [], [], threading.Lock()
    threads = [
        threading.Thread(target=worker, args=(args, share, password, timings, errors, lock))
        for share in shares if share
    ]
    started = time.perf_counter()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    elapsed = time.perf_counter() - started

    sent = len(timings)
    print(f"sent {sent} of {args.count} in {elapsed:.1f} s "
          f"= {sent / elapsed:.1f} msg/s over {len(threads)} connections")
    if timings:
        ordered = sorted(timings)
        p95 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]
        print(f"per message: p50 {statistics.median(ordered) * 1000:.0f} ms, p95 {p95 * 1000:.0f} ms")
    if errors:
        print(f"{len(errors)} errors, first: {errors[0]}")
    raise SystemExit(1 if errors else 0)


if __name__ == "__main__":
    main()
