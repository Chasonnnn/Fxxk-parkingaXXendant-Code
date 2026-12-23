#!/usr/bin/env python3
"""Print wide context around the permit-issue function and the K6 helper."""
src = open("/tmp/index.js", encoding="utf-8", errors="replace").read()

# The exchange + issue function lives around 1645900-1647500
print("=== FULL FUNCTION CONTEXT (1645700-1647800) ===")
print(src[1645700:1647800])
print()

# Find K6 definition
import re
for m in re.finditer(r"(function K6|K6=|const K6|var K6|let K6)", src):
    i = m.start()
    print(f"=== K6 definition @ {i} ===")
    print(src[i:i+900])
    print()