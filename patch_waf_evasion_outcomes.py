#!/usr/bin/env python3
"""
Patch: replace binary blocked/not-blocked check in WAFEvasionTester
with a 4-way outcome classification (no_response / waf_blocked /
backend_error / landed) -- a bare HTTP 500 was getting misclassified
as "not blocked" (i.e. treated as evidence of a landed bypass) when it
more likely means the WAF passed the payload through and it broke
something downstream, which is a different, weaker signal than a
clean 200 response.

Run from PhantomStrike project root:
    python3 patch_waf_evasion_outcomes.py
"""

path = "phantomstrike/vuln/waf_evasion.py"

with open(path, "r") as f:
    content = f.read()

# --- Patch 1: outcome classification in _test_one() -----------------------

old_1 = '''        resp = self._send(payload)
        if resp is None:
            status, blocked = None, None
        else:
            status = resp.status_code
            blocked = (status == 403)

        result = {
            "source": source,        # "boolean_pair" | "auth_bypass"
            "technique": technique,  # "baseline" | comment_splitting | ...
            "payload": payload,
            "status_code": status,
            "blocked": blocked,
        }
        self.results.append(result)

        tag = "BLOCKED" if blocked else ("LANDED" if blocked is False else "NO RESPONSE")
        logger.info(f"[{technique}] {tag} (HTTP {status}) -- {payload[:60]!r}")
        return result'''

new_1 = '''        resp = self._send(payload)
        status = resp.status_code if resp is not None else None

        # 4-way classification, not a binary blocked/not-blocked --
        # a bare HTTP 500 means the WAF let the payload through but
        # something broke downstream (backend error, not necessarily
        # a working attack). That's a genuinely different, WEAKER
        # signal than a clean 200 -- conflating the two would count
        # "we broke the backend" as "we landed a bypass", exactly the
        # kind of false-positive this project exists to avoid.
        if status is None:
            outcome = "no_response"
        elif status == 403:
            outcome = "waf_blocked"
        elif status >= 500:
            outcome = "backend_error"  # WAF passed it through, but not confirmed as a real landed attack
        else:
            outcome = "landed"         # WAF passed it through AND backend responded normally -- the real signal

        result = {
            "source": source,        # "boolean_pair" | "auth_bypass"
            "technique": technique,  # "baseline" | comment_splitting | ...
            "payload": payload,
            "status_code": status,
            "outcome": outcome,
        }
        self.results.append(result)

        logger.info(f"[{technique}] {outcome.upper()} (HTTP {status}) -- {payload[:60]!r}")
        return result'''

assert old_1 in content, "PATCH 1 FAILED: _test_one block not found -- aborting, no changes written"
content = content.replace(old_1, new_1)

# --- Patch 2: summary logic in run() ---------------------------------------

old_2 = '''        out_path = self._save_results()
        landed = [r for r in self.results if r["blocked"] is False]
        logger.success(
            f"WAF evasion test complete -- {len(landed)}/{len(self.results)} "
            f"payload(s) not blocked (HTTP != 403), saved to {out_path}. "
            f"Manually check the ModSecurity audit log / actual DVWA "
            f"response for each 'landed' result before calling it a real bypass."
        )
        return self.results'''

new_2 = '''        out_path = self._save_results()
        landed = [r for r in self.results if r["outcome"] == "landed"]
        backend_errors = [r for r in self.results if r["outcome"] == "backend_error"]
        logger.success(
            f"WAF evasion test complete -- {len(landed)}/{len(self.results)} "
            f"payload(s) landed (clean non-403 response), "
            f"{len(backend_errors)} backend_error (WAF passed it, response was 5xx -- "
            f"inconclusive, needs manual check), saved to {out_path}. "
            f"Manually check the ModSecurity audit log / actual DVWA "
            f"response for each 'landed' result before calling it a real bypass."
        )
        return self.results'''

assert old_2 in content, "PATCH 2 FAILED: run() summary block not found -- aborting, no changes written"
content = content.replace(old_2, new_2)

with open(path, "w") as f:
    f.write(content)

print("Patch applied successfully to", path)
