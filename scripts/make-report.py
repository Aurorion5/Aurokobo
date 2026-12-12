#!/usr/bin/env python3
"""Builds a DRAFT incident report from the files in evidence/.
Facts (times, requests, alerts, counts, evidence index) come from those files.
Sections marked TO WRITE need your judgement. Read every claim against its
evidence ID before you keep it."""
import csv
import pathlib
import re
import subprocess
from collections import Counter
from datetime import datetime, timezone

EV = pathlib.Path("evidence")
OUT = pathlib.Path("report")
OUT.mkdir(exist_ok=True)

SLICES = [
    ("s1-failed-logins", "Slice 1: failed logins", "before"),
    ("s2-recovery", "Slice 2: account recovery", "before"),
    ("s3-wallet-spend", "Slice 3: card checkout (the file name says wallet, but this order was paid by card)", "before"),
    ("s4-wallet-spend", "Slice 4: checkout paid from the wallet", "before"),
    ("s5-detected-run", "Slice 5: live run with custom rules (the reset failed in this run)", "after"),
    ("s6-reset-and-spend", "Slice 6: live run with custom rules (full chain)", "after"),
]

REQ = re.compile(r'^(\S+) - - \[(\d+/\w+/\d{4}:\d\d:\d\d:\d\d) \+0000\] "(\w+) (\S+) HTTP/[\d.]+" (\d+) (\S+)')
ALERT = re.compile(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.\d+\+0000\s+L(\d+)\s+rule (\d+)\s+(.*)$')


def esc(s):
    return s.replace("|", "\\|")


def label(method, path, status):
    if method == "POST" and path.startswith("/rest/user/login"):
        return "Login succeeded" if status.startswith("2") else "Login rejected"
    if path.startswith("/rest/user/security-question"):
        return "Security question lookup"
    if method == "POST" and path == "/rest/user/reset-password":
        return "Password reset completed" if status.startswith("2") else "Password reset rejected"
    if method == "POST" and path.startswith("/api/Cards"):
        return "Payment card added"
    if method == "PUT" and path == "/rest/wallet/balance":
        return "Wallet top-up"
    if method == "POST" and re.fullmatch(r"/rest/basket/\d+/checkout", path):
        return "Checkout"
    return None


def parse_slice(key):
    p = EV / f"EV-A-{key}.txt"
    window, mode = "", None
    reqs, alerts = [], []
    for line in p.read_text().splitlines():
        if line.startswith("# Window:"):
            window = line[len("# Window:"):].strip()
        elif line.startswith("## Juice Shop"):
            mode = "log"
        elif line.startswith("## Wazuh alerts"):
            mode = "alerts"
        elif mode == "log":
            m = REQ.match(line)
            if m:
                _ip, ts, method, path, status, _size = m.groups()
                lab = label(method, path, status)
                if lab:
                    reqs.append({"t": datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S"),
                                 "lab": lab, "req": f"{method} {path}", "status": status})
        elif mode == "alerts":
            m = ALERT.match(line)
            if m:
                ts, lvl, rule, desc = m.groups()
                alerts.append({"t": datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S"),
                               "level": int(lvl), "rule": rule, "desc": desc})
    return {"key": key, "window": window, "reqs": reqs, "alerts": alerts, "file": p.name}


def timeline(sl):
    rows = [(r["t"], 0, "Request", f'{r["lab"]}: `{r["req"]}`', r["status"]) for r in sl["reqs"]]
    rows += [(a["t"], 1, "Alert", f'rule {a["rule"]}: {a["desc"]}', f'L{a["level"]}') for a in sl["alerts"]]
    rows.sort(key=lambda x: (x[0], x[1]))
    out = ["| Time (UTC) | Type | What | Status or level |", "|---|---|---|---|"]
    for t, _, kind, what, st in rows:
        out.append(f"| {t:%H:%M:%S} | {kind} | {esc(what)} | {st} |")
    return out


def first(reqs, lab, after=None):
    for r in reqs:
        if r["lab"] == lab and (after is None or r["t"] >= after):
            return r
    return None


def secs(a, b):
    return int((b - a).total_seconds())


def intervals(sl):
    reqs = sorted(sl["reqs"], key=lambda r: r["t"])
    reset = first(reqs, "Password reset completed")
    if not reset:
        return []
    out = []
    rej = first(reqs, "Password reset rejected")
    login = first(reqs, "Login succeeded", reset["t"])
    chk = first(reqs, "Checkout", reset["t"])
    if rej and rej["t"] < reset["t"]:
        out.append(f'- First rejected reset attempt to completed reset: {secs(rej["t"], reset["t"])} s ({rej["t"]:%H:%M:%S} to {reset["t"]:%H:%M:%S})')
    if login:
        out.append(f'- Completed reset to successful login: {secs(reset["t"], login["t"])} s ({reset["t"]:%H:%M:%S} to {login["t"]:%H:%M:%S})')
    if chk:
        out.append(f'- Completed reset to checkout: {secs(reset["t"], chk["t"])} s ({reset["t"]:%H:%M:%S} to {chk["t"]:%H:%M:%S})')
    return out


STEPS = [
    ("Rejected request (401)", lambda r: r["status"] == "401", "31101"),
    ("Password reset completed", lambda r: r["lab"] == "Password reset completed", "100100"),
    ("Successful login", lambda r: r["lab"] == "Login succeeded", "100101"),
    ("Checkout", lambda r: r["lab"] == "Checkout", "100102"),
    ("Payment card added", lambda r: r["lab"] == "Payment card added", None),
    ("Wallet top-up", lambda r: r["lab"] == "Wallet top-up", None),
    ("Security question lookup", lambda r: r["lab"] == "Security question lookup", None),
]


def evidence_index():
    rows = []
    with open(EV / "EVIDENCE-REGISTER.csv", newline="") as f:
        for row in csv.reader(f):
            if len(row) < 5 or row[0] == "id":
                continue
            rows.append((row[0], row[1], row[2], ",".join(row[3:-1]), row[-1]))
    return rows


def main():
    slices = {k: parse_slice(k) for k, _, _ in SLICES}
    groups = {}
    for g in ("before", "after"):
        groups[g] = ([r for k, _, gg in SLICES if gg == g for r in slices[k]["reqs"]],
                     [a for k, _, gg in SLICES if gg == g for a in slices[k]["alerts"]])
    git = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    now = datetime.now(timezone.utc)
    L = []
    add = L.append

    add("# AuroKobo: End-to-End Mobile-Money Account Takeover Investigation (DRAFT)")
    add("")
    add(f"Generated {now:%Y-%m-%d %H:%M} UTC from commit `{git}` by `scripts/make-report.py`.")
    add("")
    add("> This is a draft. Times, requests, alerts, counts and the evidence index are read from the files in `evidence/`. Anything marked **TO WRITE** needs your own judgement. The ATT&CK and NIST sections are my draft mappings, so check each one before you keep it.")
    add("")
    add("## Evidence classes")
    add("")
    add("- **O Observed:** recorded in a file in `evidence/`.")
    add("- **S Scenario:** part of the story, assumed, not observed (the SIM swap, and the \"attacker\" being my own browser).")
    add("- **I Illustrative:** an example that shows an idea, not a result.")
    add("- **T Theoretical:** reasoned, not tested.")
    add("")
    add("## 1. Summary")
    add("")
    add("> **TO WRITE:** three or four sentences. What happened. What Wazuh saw before the custom rules. What it sees now. What it still cannot see.")
    add("")
    add("## 2. Scope and set-up")
    add("")
    add("- Fictional app: AuroKobo, a mobile-money style wallet, built on stock OWASP Juice Shop v20.3.0 (pinned).")
    add("- Monitoring: Wazuh 4.14.7 in Docker in a GitHub Codespace. A sensor agent reads Juice Shop's access log from a shared read-only volume.")
    add("- Starting condition (S): a SIM swap is assumed. Juice Shop has no phone or SMS step, so the swap is not simulated.")
    add("- The \"attacker\" is my own browser against my own lab (S). No real accounts or money were involved.")
    add("- Built from the repository on a fresh Codespace: see the evidence index (EV-P0-0019, EV-D3-0006, EV-D3-0007).")
    add("")
    add("## 3. Timeline")
    add("")
    add("Only the requests that matter to the story are listed. Page-load requests are left out. Alert times are when Wazuh processed the line, usually one to three seconds after the request.")
    for k, title, g in SLICES:
        sl = slices[k]
        add("")
        add(f"### {title}")
        add("")
        add(f"Window: {sl['window']}. Source: `{sl['file']}`. Run: {'before the custom rules' if g == 'before' else 'with the custom rules active'}.")
        add("")
        L.extend(timeline(sl))
        iv = intervals(sl)
        if iv:
            add("")
            L.extend(iv)
    add("")
    add("## 4. What Wazuh saw, before and after the custom rules")
    add("")
    add("Before = slices 1 to 4. After = slices 5 and 6.")
    add("")
    add("| Step | Rule that covers it | Before: requests | Before: alerts | After: requests | After: alerts |")
    add("|---|---|---|---|---|---|")
    for name, f, rule in STEPS:
        cells = []
        for g in ("before", "after"):
            reqs, alerts = groups[g]
            cells.append(str(sum(1 for r in reqs if f(r))))
            cells.append(str(sum(1 for a in alerts if a["rule"] == rule)) if rule else "no rule")
        add(f"| {name} | {rule or 'none'} | " + " | ".join(cells) + " |")
    add("")
    add("A step with more requests than alerts is not always a miss. 100100, 100101 and 100102 are sequence rules and fire only after the earlier step (see EV-D3-0010, where a checkout with no recent reset raised no alert).")
    add("")
    add("All alerts by rule:")
    add("")
    add("| Rule | Level | Description | Before | After |")
    add("|---|---|---|---|---|")
    info = {}
    cnt = {"before": Counter(), "after": Counter()}
    for g in ("before", "after"):
        for a in groups[g][1]:
            info[a["rule"]] = (a["level"], a["desc"])
            cnt[g][a["rule"]] += 1
    for rule in sorted(info):
        lvl, desc = info[rule]
        add(f"| {rule} | {lvl} | {esc(desc)} | {cnt['before'][rule]} | {cnt['after'][rule]} |")
    add("")
    add("> **TO WRITE:** what this table means. Which steps were invisible before, which are visible now, and which are still invisible.")
    add("")
    add("## 5. MITRE ATT&CK mapping (draft: my judgement, verify each ID at attack.mitre.org)")
    add("")
    add("| Technique | Where it shows | Class | Evidence |")
    add("|---|---|---|---|")
    add("| T1451 SIM Card Swap (Mobile matrix) | Assumed starting condition | S | none (assumed) |")
    add("| T1110 Brute Force | Repeated rejected logins and wrong security answers | O for the requests, S for the intent | EV-A-0001, EV-D3-0011 |")
    add("| T1098 Account Manipulation | Password changed through the recovery flow | O | EV-A-0002, EV-D3-0011 |")
    add("| T1078 Valid Accounts | Login with the new password | O | EV-A-0002 |")
    add("| T1657 Financial Theft | Checkout and wallet use after the takeover | O for the requests, S for the theft (no real money) | EV-A-0003, EV-A-0004, EV-D3-0011 |")
    add("| T1595.002 Vulnerability Scanning | The label the built-in rule 31151 gives a burst of 14 or more failures. This is Wazuh's label, not my judgement. | O | EV-D3-0005 |")
    add("")
    add("## 6. NIST CSF 2.0 mapping (draft)")
    add("")
    add("| Function | What this project did | Evidence | Status |")
    add("|---|---|---|---|")
    add("| Govern (GV) | TO WRITE: roles, policy and risk decisions for the fictional company | | not started |")
    add("| Identify (ID) | Surveyed the app's money-moving and account-recovery functions | `docs/M3-functionality-survey.md` | drafted |")
    add("| Protect (PR) | TO WRITE: protective controls recommended for the recovery and wallet flows | | not started |")
    add("| Detect (DE) | Telemetry from the app log into Wazuh (DE.CM). Custom rules 100100 to 100102 for the takeover sequence (DE.AE). | EV-D3-0003, EV-D3-0006, EV-D3-0007, EV-D3-0009, EV-D3-0010, EV-D3-0011 | done and tested on two live runs |")
    add("| Respond (RS) | TO WRITE: triage, containment and communication steps | | not started |")
    add("| Recover (RC) | TO WRITE: restoring the account and wallet, lessons learned | | not started |")
    add("")
    add("## 7. Limits (review before publishing)")
    add("")
    add("- The Juice Shop access log has no request bodies, usernames or payment method. A failed login cannot be tied to an account, and a checkout paid by card looks the same as one paid from the wallet (EV-A-0003 and EV-A-0004: both 200, 45 bytes).")
    add("- The custom rules key on source address and sequence. An attacker who changes address between steps would not match. This was not tested.")
    add("- Rule 100101 counts any 4xx from the same source, including wrong security answers (EV-D3-0011). That helps here but would be noisy on a real site.")
    add("- The recovery question lookup is still level 0 (EV-D3-0008).")
    add("- The thresholds (5 failures, 15 minutes, 30 minutes) are my judgement. They were tested on recorded lines (EV-D3-0009) and two live runs. The exact minimum count that triggers 100101 was not tested.")
    add("- Automatic installation of the rules on a fresh build is not yet proven.")
    add("")
    add("## 8. Respond, Govern and Recover")
    add("")
    add("> **TO WRITE** in the later stages.")
    add("")
    add("## 9. Evidence index")
    add("")
    add("| ID | Date | Class | What it shows | File |")
    add("|---|---|---|---|---|")
    for i, d, c, w, f in evidence_index():
        add(f"| {i} | {d} | {c} | {esc(w)} | `{f}` |")
    add("")

    path = OUT / "AUROKOBO-INCIDENT-REPORT.draft.md"
    path.write_text("\n".join(L))
    n = sum(1 for line in L if "TO WRITE" in line)
    print(f"Wrote {path} ({len(L)} lines). {n} lines marked TO WRITE.")


if __name__ == "__main__":
    main()