#!/usr/bin/env python3
"""Fit spam/phishing thresholds from `antispam-eval --per-record` output.

The input is the JSON object printed by `antispam-eval --json --per-record`.
Only identifiers, labels, scores and the heuristic delta are read; message
content is never present in that output.

The score used here matches `rmail::antispam::policy`:

    adjusted_spam = clamp01(spam + heuristic_delta * heuristic_weight)
    quarantine     = max(adjusted_spam, phishing) >= spam_threshold
                     or phishing >= phishing_threshold

`bulk` is excluded, as in the evaluator's binary metrics.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

POSITIVE_LABELS = {"spam", "phishing"}
NEGATIVE_LABELS = {"ham", "auto_reply"}
EXCLUDED_LABELS = {"bulk"}


def load_json(path: Path) -> dict:
    raw = path.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        return json.loads(raw.decode("utf-16"))
    if raw.startswith(b"\xfe\xff"):
        return json.loads(raw.decode("utf-16"))
    return json.loads(raw.decode("utf-8-sig"))


def clamp01(value: float) -> float:
    return max(0.0, min(1.0, value))


def evaluate(
    positives: list[dict],
    negatives: list[dict],
    spam_threshold: float,
    phishing_threshold: float,
    heuristic_weight: float,
) -> dict:
    def adjusted(row: dict) -> float:
        return clamp01(row["spam"] + row["heuristic_delta"] * heuristic_weight)

    def quarantine(row: dict) -> bool:
        # policy::classify lifts the spam band with max(combined, phishing).
        return (
            max(adjusted(row), row["phishing"]) >= spam_threshold
            or row["phishing"] >= phishing_threshold
        )

    tp = sum(1 for row in positives if quarantine(row))
    fp = sum(1 for row in negatives if quarantine(row))
    fn = len(positives) - tp
    tn = len(negatives) - fp
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / len(positives) if positives else None
    fpr = fp / len(negatives) if negatives else None
    if precision is None or recall is None or precision + recall == 0:
        f1 = None
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "spam_threshold": round(spam_threshold, 4),
        "phishing_threshold": round(phishing_threshold, 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": None if precision is None else round(precision, 4),
        "recall": None if recall is None else round(recall, 4),
        "fpr": None if fpr is None else round(fpr, 4),
        "f1": None if f1 is None else round(f1, 4),
    }


def sweep(positives: list[dict], negatives: list[dict], heuristic_weight: float) -> dict:
    grid = [index / 100 for index in range(50, 101)]
    results = [
        evaluate(positives, negatives, spam, phishing, heuristic_weight)
        for spam in grid
        for phishing in grid
    ]
    best_f1 = max(results, key=lambda row: (row["f1"] or 0.0, row["recall"] or 0.0))
    best_at_fpr = {}
    for limit in (0.20, 0.10, 0.05, 0.02, 0.01, 0.0):
        candidates = [
            row for row in results if row["fpr"] is not None and row["fpr"] <= limit
        ]
        best_at_fpr[str(limit)] = (
            max(candidates, key=lambda row: (row["recall"] or 0.0, row["precision"] or 0.0))
            if candidates
            else None
        )
    return {"best_f1": best_f1, "best_at_fpr": best_at_fpr, "grid_results": results}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="antispam-eval --per-record JSON")
    parser.add_argument(
        "--heuristic-weight",
        type=float,
        default=0.20,
        help="same weight as Thresholds::heuristic_weight (default 0.20)",
    )
    parser.add_argument(
        "--spam-threshold", type=float, default=0.65, help="point to report (default 0.65)"
    )
    parser.add_argument(
        "--phishing-threshold",
        type=float,
        default=0.90,
        help="point to report (default 0.90)",
    )
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    args = parser.parse_args(argv)

    data = load_json(args.input)
    rows = data.get("per_record")
    if not isinstance(rows, list):
        print("error: input has no per_record array", file=sys.stderr)
        return 2
    positives = [
        row
        for row in rows
        if not row.get("unavailable")
        and row.get("label") in POSITIVE_LABELS
        and row.get("spam") is not None
        and row.get("phishing") is not None
    ]
    negatives = [
        row
        for row in rows
        if not row.get("unavailable")
        and row.get("label") in NEGATIVE_LABELS
        and row.get("spam") is not None
        and row.get("phishing") is not None
    ]
    excluded = [
        row
        for row in rows
        if row.get("label") in EXCLUDED_LABELS and not row.get("unavailable")
    ]

    result = {
        "input": str(args.input),
        "records": len(rows),
        "positives": len(positives),
        "negatives": len(negatives),
        "excluded": len(excluded),
        "heuristic_weight": args.heuristic_weight,
        "reported_point": evaluate(
            positives,
            negatives,
            args.spam_threshold,
            args.phishing_threshold,
            args.heuristic_weight,
        ),
        **sweep(positives, negatives, args.heuristic_weight),
    }
    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    point = result["reported_point"]
    print(
        f"records={result['records']} positives={result['positives']} "
        f"negatives={result['negatives']} excluded={result['excluded']}"
    )
    print(
        "reported "
        f"{point['spam_threshold']}/{point['phishing_threshold']}: "
        f"TP={point['tp']} FP={point['fp']} FN={point['fn']} "
        f"precision={point['precision']} recall={point['recall']} "
        f"fpr={point['fpr']} f1={point['f1']}"
    )
    best = result["best_f1"]
    print(
        "best_f1 "
        f"{best['spam_threshold']}/{best['phishing_threshold']}: "
        f"TP={best['tp']} FP={best['fp']} FN={best['fn']} "
        f"precision={best['precision']} recall={best['recall']} "
        f"fpr={best['fpr']} f1={best['f1']}"
    )
    for limit, row in result["best_at_fpr"].items():
        if row is not None:
            print(
                f"best_fpr<={limit} "
                f"{row['spam_threshold']}/{row['phishing_threshold']}: "
                f"TP={row['tp']} FP={row['fp']} FN={row['fn']} "
                f"precision={row['precision']} recall={row['recall']} "
                f"fpr={row['fpr']} f1={row['f1']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
