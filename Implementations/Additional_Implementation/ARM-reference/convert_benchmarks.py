#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 or CC0-1.0
"""Summarize Cortex-M4 KEX measurements collected by benchmarks.py or Make."""

import argparse
import csv
import sys
from collections import defaultdict
from pathlib import Path
from statistics import mean

STAGES = (
    "kex_init_a", "kex_init_b",
    "kex_generate_pass1_msg_a", "kex_generate_pass2_msg_b",
    "kex_generate_pass3_msg_a", "kex_generate_pass4_msg_b",
    "kex_derive_ss_a", "kex_derive_ss_b",
)
SECTIONS = (".text", ".data", ".bss", ".total")
HEADER = ("Scheme", "Implementation", "Stage or section", "Speed samples",
          "Mean cycles", "Min cycles", "Max cycles", "Peak stack [bytes]",
          "Max size [bytes]")


def measurements():
    results = defaultdict(lambda: defaultdict(list))
    for kind, suffix in (("speed", "cycles"), ("stack", "stack usage"), ("size", "bytes")):
        names = SECTIONS if kind == "size" else STAGES
        labels = {f"{name} {suffix}:": name for name in names}
        for path in Path("benchmarks", kind, "crypto_kex").glob("*/*/*"):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            if "ERROR" in text:
                print(f"Skipping failed measurement {path}", file=sys.stderr)
                continue
            # The target sends each label and value on consecutive lines.
            # Make can store multiple iterations together in one file.
            lines = text.splitlines()
            for label, value in zip(lines, lines[1:]):
                if label in labels and value.strip().isdigit():
                    key = (path.parent.parent.name, path.parent.name)
                    results[key][kind, labels[label]].append(int(value))
    return results


def rows():
    for (scheme, impl), data in sorted(measurements().items()):
        for stage in STAGES:
            cycles = data.get(("speed", stage))
            stack = data.get(("stack", stage))
            if not cycles and not stack:
                continue
            stats = ("",) * 4
            if cycles:
                stats = (len(cycles), round(mean(cycles), 2), min(cycles), max(cycles))
            yield scheme, impl, stage, *stats, max(stack) if stack else "", ""
        for section in SECTIONS:
            sizes = data.get(("size", section))
            if sizes:
                yield scheme, impl, section, "", "", "", "", "", max(sizes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("format", choices=("csv", "md"))
    args = parser.parse_args()
    if args.format == "csv":
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(HEADER)
        writer.writerows(rows())
    else:
        print("| " + " | ".join(HEADER) + " |")
        print("| " + " | ".join(["---"] * len(HEADER)) + " |")
        for row in rows():
            print("| " + " | ".join(str(v) if v != "" else "—" for v in row) + " |")


if __name__ == "__main__":
    main()
