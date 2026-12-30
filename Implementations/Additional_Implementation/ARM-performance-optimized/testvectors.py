#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 or CC0-1.0
"""The assembly-only bundle has no host implementation. Use the ICCS vectors."""
from interface import get_platform, parse_arguments
from kat import KatVerifier

if __name__ == "__main__":
    args, rest = parse_arguments()
    platform, settings = get_platform(args)
    with platform:
        raise SystemExit(KatVerifier(settings, platform).test_all(rest))
