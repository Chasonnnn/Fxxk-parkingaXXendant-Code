#!/usr/bin/env python3
"""Find how the SPA builds the final permits/temporary request after the token exchange."""
import re

src = open("/tmp/index.js", encoding="utf-8", errors="replace").read()
print(f"bundle size: {len(src)}")

NEEDLES = [
    "accounts/auth/tokens",
    "auth/tokens",
    "Exchange the raw passcode",
    "permits/temporary",
    "password",
    "expires",
]
for needle in NEEDLES:
    idxs = [m.start() for m in re.finditer(re.escape(needle), src)]
    print(f"\n=== '{needle}': {len(idxs)} occurrence(s) ===")
    for i in idxs[:6]:
        seg = src[max(0, i - 220): i + 260]
        seg = seg.replace("\n", " ")
        print(f"  @ {i}: ...{seg}...")
        print("  " + "-" * 60)