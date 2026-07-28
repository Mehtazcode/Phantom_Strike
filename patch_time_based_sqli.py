#!/usr/bin/env python3
"""
Patch: fix SQLI_SLEEP_PAYLOAD row-multiplication bug + add bounded
time window so a timeout can't masquerade as a confirmed time-based
SQLi finding.

Run from PhantomStrike project root:
    python3 patch_time_based_sqli.py
"""

path = "phantomstrike/vuln/vuln_detector.py"

with open(path, "r") as f:
    content = f.read()

# --- Patch 1: payload + constants -----------------------------------------

old_constants = '''SQLI_SLEEP_PAYLOAD = "1' OR SLEEP(5)-- -"
SQLI_TIME_DELAY_SECONDS = 5'''

new_constants = '''# Switched from OR to AND -- confirmed via real testing that DVWA's
# `WHERE user_id = '$id'` gets scanned row-by-row, and OR SLEEP(N)
# evaluates the SLEEP() on every row it checks (not once total), so a
# 5-row users table turned a "5 second" sleep into ~20-25s actual delay
# -- long enough to blow past HTTP_REQUEST_TIMEOUT and get treated as a
# request failure/timeout that could be mistaken for a hit. AND SLEEP(N)
# only fires when user_id actually matches, so it evaluates once.
# Confirmed via curl: OR SLEEP(1) -> ~4s (row multiplication), vs
# AND SLEEP(5) -> ~4.57s (single clean evaluation).
SQLI_SLEEP_PAYLOAD = "1' AND SLEEP(5)-- -"
SQLI_TIME_DELAY_SECONDS = 5
# Upper bound on the detection window. Anything past this is treated as
# inconclusive rather than confirmed -- a genuinely slow/hung request
# (e.g. hitting HTTP_REQUEST_TIMEOUT) should never be indistinguishable
# from a real single SLEEP(N) delay just because both took "a while".
SQLI_TIME_UPPER_BOUND_SECONDS = SQLI_TIME_DELAY_SECONDS + 3'''

assert old_constants in content, "PATCH 1 FAILED: old_constants string not found -- aborting, no changes written"
content = content.replace(old_constants, new_constants)

# --- Patch 2: bounded detection window -------------------------------------

old_block = '''            if (sleep_resp is not None
                    and baseline_elapsed < 2.0
                    and sleep_elapsed > (SQLI_TIME_DELAY_SECONDS - 1)):
                evidence = (
                    f"baseline={baseline_elapsed:.2f}s, "
                    f"SLEEP({SQLI_TIME_DELAY_SECONDS}) payload={sleep_elapsed:.2f}s"
                )
                findings.append(self._make_finding(
                    "SQLi", param_name, SQLI_SLEEP_PAYLOAD, "high", evidence,
                    True, "time_based",
                ))
                logger.finding("high", f"Time-based blind SQLi confirmed on '{param_name}' -- {evidence}")'''

new_block = '''            if (sleep_resp is not None
                    and baseline_elapsed < 2.0
                    and (SQLI_TIME_DELAY_SECONDS - 1) < sleep_elapsed < SQLI_TIME_UPPER_BOUND_SECONDS):
                evidence = (
                    f"baseline={baseline_elapsed:.2f}s, "
                    f"SLEEP({SQLI_TIME_DELAY_SECONDS}) payload={sleep_elapsed:.2f}s"
                )
                findings.append(self._make_finding(
                    "SQLi", param_name, SQLI_SLEEP_PAYLOAD, "high", evidence,
                    True, "time_based",
                ))
                logger.finding("high", f"Time-based blind SQLi confirmed on '{param_name}' -- {evidence}")
            elif (sleep_resp is not None
                    and baseline_elapsed < 2.0
                    and sleep_elapsed >= SQLI_TIME_UPPER_BOUND_SECONDS):
                # Elevated response time, but outside the expected single-
                # delay window -- could be row-multiplication on a
                # different payload shape, network jitter, unrelated
                # server load, or the request timing out entirely. Not
                # enough on its own to call this confirmed SQLi -- that
                # would be exactly the kind of false-positive this
                # project is built to avoid.
                logger.warning(
                    f"Elevated response time on '{param_name}' ({sleep_elapsed:.2f}s) "
                    f"but outside expected single-delay window ({SQLI_TIME_DELAY_SECONDS-1}-"
                    f"{SQLI_TIME_UPPER_BOUND_SECONDS}s) -- not confirming as time-based SQLi"
                )'''

assert old_block in content, "PATCH 2 FAILED: old_block string not found -- aborting, no changes written"
content = content.replace(old_block, new_block)

with open(path, "w") as f:
    f.write(content)

print("Patch applied successfully to", path)
