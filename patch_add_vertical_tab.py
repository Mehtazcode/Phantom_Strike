#!/usr/bin/env python3
"""
Patch: add vertical tab (\\x0B) as a 4th whitespace alternate in
waf_evasion.py. Grounded in a real, CVE-tracked CRS bypass
(CVE-2020-22669 / CRS GitHub issue #1727), which used a vertical tab
as a SQL-legal whitespace substitute to evade an older libinjection
tokenizer. CRS is now several versions past that fix (this lab runs
3.3.9), so the expected result here is another confirmed block --
still worth running for a citable "confirmed patched" data point,
same discipline as the whitespace_newline / overlong_utf8 results.

Run from PhantomStrike project root:
    python3 patch_add_vertical_tab.py
"""

path = "phantomstrike/vuln/waf_evasion.py"

with open(path, "r") as f:
    content = f.read()

old = '''WHITESPACE_ALTERNATES = {
    "whitespace_inline_comment": "/**/",
    "whitespace_tab": "\\t",
    "whitespace_newline": "\\n",
}'''

new = '''WHITESPACE_ALTERNATES = {
    "whitespace_inline_comment": "/**/",
    "whitespace_tab": "\\t",
    "whitespace_newline": "\\n",
    # Vertical tab (0x0B) -- distinct byte from a normal tab (0x09).
    # Grounded in a real CVE-tracked bypass (CVE-2020-22669 / CRS
    # GitHub issue #1727), which used \\x0B as a SQL-legal whitespace
    # substitute to evade an older libinjection tokenizer. Expected
    # to be blocked here since CRS 3.3.9 (this lab's version) is well
    # past that fix -- testing anyway for a citable "confirmed
    # patched" data point rather than assuming.
    "whitespace_vertical_tab": "\\x0b",
}'''

assert old in content, "PATCH FAILED: WHITESPACE_ALTERNATES block not found -- aborting, no changes written"
content = content.replace(old, new)

with open(path, "w") as f:
    f.write(content)

print("Patch applied successfully to", path)
