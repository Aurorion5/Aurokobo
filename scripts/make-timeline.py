#!/usr/bin/env python3
"""Builds report/timeline.html, a self-contained interactive timeline, from the
files in evidence/. It reuses the parser in make-report.py, so the timeline and
the report read the evidence the same way. Everything shown comes from those files."""
import importlib.util
import json
import pathlib
import subprocess
from datetime import datetime, timezone

spec = importlib.util.spec_from_file_location("mr", pathlib.Path(__file__).with_name("make-report.py"))
mr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mr)

# Per run: button label, evidence ID, what to notice (all facts from the evidence register).
META = {
    "s1-failed-logins": ("1 Failed logins", "EV-A-0001",
        "Seven rejected logins in about 30 seconds. Wazuh raised seven level 5 alerts and no burst alert, because the built-in burst rule needs 14 within 90 seconds."),
    "s2-recovery": ("2 Recovery", "EV-A-0002",
        "The recovery flow works end to end: a security question lookup, a completed password reset, and a login 23 seconds later. Wazuh raised nothing."),
    "s3-wallet-spend": ("3 Card checkout", "EV-A-0003",
        "Login, a card added, a wallet top-up and a checkout paid by card. The wallet was funded inside this run. Wazuh raised nothing."),
    "s4-wallet-spend": ("4 Wallet checkout", "EV-A-0004",
        "A checkout paid from the wallet (balance 100 to 97.02). The log shows the same request as the card checkout in run 3. Wazuh raised nothing."),
    "s5-detected-run": ("5 Live run", "EV-D3-0010",
        "The first run with the custom rules on. The reset failed (401), so rules 100100 and 100102 had nothing to fire on. Rule 100101 fired on the login."),
    "s6-reset-and-spend": ("6 Full chain", "EV-D3-0011",
        "The full chain with the custom rules on: four wrong answers, a completed reset, a login and a checkout. All three custom rules fired. Rule 100101 may also have counted failed requests from the earlier run, so this run does not show that four failures are enough."),
}

GROUP_LABEL = {"before": "Custom rules off", "after": "Custom rules on"}

# ATT&CK IDs are my mapping (see the report, section 5). 31151 is Wazuh's own label.
ATTACK_REQ = {
    "Login rejected": "T1110",
    "Password reset rejected": "T1110",
    "Password reset completed": "T1098",
    "Login succeeded": "T1078",
    "Checkout": "T1657",
}
ATTACK_ALERT = {"100100": "T1098", "100101": "T1110", "100102": "T1657", "31151": "T1595.002"}

CHIPS = [
    ("Rejected requests", lambda r: r["status"] == "401", "31101"),
    ("Password reset", lambda r: r["lab"] == "Password reset completed", "100100"),
    ("Login", lambda r: r["lab"] == "Login succeeded", "100101"),
    ("Checkout", lambda r: r["lab"] == "Checkout", "100102"),
]

NO_RULE = ("Payment card added", "Wallet top-up", "Security question lookup")


def rule_matches(rule, r):
    if rule == "31101":
        return r["status"] == "401"
    if rule == "100100":
        return r["lab"] == "Password reset completed"
    if rule == "100101":
        return r["lab"] == "Login succeeded"
    if rule == "100102":
        return r["lab"] in ("Checkout", "Wallet top-up")
    return False


def silent_reason(group, r, reqs):
    if r["lab"] in NO_RULE:
        return "Nothing raised. No rule covers this step."
    if group == "before":
        return "Nothing raised. The custom rule for this step did not exist yet."
    if r["lab"] == "Checkout":
        earlier = [x for x in reqs if x["lab"] == "Password reset completed" and x["t"] <= r["t"]]
        if not earlier:
            return "Nothing raised. No completed reset came before this checkout in this run."
    return "Nothing raised."


def build_run(key, title, group):
    sl = mr.parse_slice(key)
    reqs = sorted(sl["reqs"], key=lambda r: r["t"])
    alerts = sorted(sl["alerts"], key=lambda a: a["t"])

    # Pair each alert with the earliest unpaired request of the matching kind at or before it.
    paired = {}
    leftover = []
    for a in alerts:
        hit = None
        for i, r in enumerate(reqs):
            if i not in paired and rule_matches(a["rule"], r) and r["t"] <= a["t"]:
                hit = i
                break
        if hit is None:
            leftover.append(a)
        else:
            paired[hit] = a

    def alert_obj(a):
        tag = ATTACK_ALERT.get(a["rule"])
        detail = f'Wazuh rule {a["rule"]}, level {a["level"]}, raised at {a["t"]:%H:%M:%S}.'
        if tag:
            detail += f" ATT&CK: {tag}" + (" (Wazuh's own label)." if a["rule"] == "31151" else " (my mapping).")
        return {"title": f'Rule {a["rule"]}', "sub": a["desc"], "pill": f'Level {a["level"]}',
                "level": a["level"], "detail": detail}

    rows = []
    for i, r in enumerate(reqs):
        tag = ATTACK_REQ.get(r["lab"])
        detail = f'{r["req"]} returned {r["status"]} at {r["t"]:%H:%M:%S}.'
        if tag:
            detail += f" ATT&CK: {tag} (my mapping)."
        row = {"t": r["t"], "req": {"title": r["lab"], "sub": r["req"], "pill": r["status"], "detail": detail},
               "alert": alert_obj(paired[i]) if i in paired else None, "silent": None}
        if i not in paired:
            row["silent"] = silent_reason(group, r, reqs)
        rows.append(row)
    for a in leftover:
        rows.append({"t": a["t"], "req": None, "alert": alert_obj(a), "silent": None})
    rows.sort(key=lambda x: x["t"])
    t0 = rows[0]["t"] if rows else None
    out_rows = []
    for x in rows:
        out_rows.append({"time": f'{x["t"]:%H:%M:%S}', "off": int((x["t"] - t0).total_seconds()),
                         "req": x["req"], "alert": x["alert"], "silent": x["silent"]})

    chips = []
    for name, f, rule in CHIPS:
        n = sum(1 for r in reqs if f(r))
        na = sum(1 for a in alerts if a["rule"] == rule)
        if n == 0:
            state = "not in this run"
        elif na > 0:
            state = "alerted"
        else:
            state = "silent"
        chips.append({"name": name, "state": state, "n": n, "alerts": na})

    short, evid, note = META[key]
    num, name = short.split(" ", 1)
    return {"title": f"Run {num}: {name.lower()}",
            "label": short, "evidence": evid, "window": sl["window"], "note": note,
            "chips": chips, "rows": out_rows,
            "stats": {"requests": len(reqs), "alerts": len(alerts),
                      "top": max([a["level"] for a in alerts], default=0)}}


TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AuroKobo incident timeline</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wght@12..96,400;12..96,600;12..96,700&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#edf1f6; --panel:#ffffff; --line:#cfd8e3; --ink:#14202f; --muted:#566377;
  --req:#1f6fb0; --l5:#8f5a00; --l10:#b85412; --l12:#b3261e; --hatch:#dbe2ec;
  --sans:"Bricolage Grotesque","Segoe UI Variable Display","Segoe UI",system-ui,sans-serif;
  --mono:ui-monospace,"Cascadia Mono",Consolas,Menlo,monospace;
}
@media (prefers-color-scheme: dark){
  :root:not([data-theme="light"]){
    --bg:#0e1623; --panel:#152033; --line:#263650; --ink:#e8edf5; --muted:#93a1b7;
    --req:#6fb1e6; --l5:#e0a32e; --l10:#ec7b3a; --l12:#ee5252; --hatch:#1c2a42;
  }
}
:root[data-theme="dark"]{
  --bg:#0e1623; --panel:#152033; --line:#263650; --ink:#e8edf5; --muted:#93a1b7;
  --req:#6fb1e6; --l5:#e0a32e; --l10:#ec7b3a; --l12:#ee5252; --hatch:#1c2a42;
}
*{box-sizing:border-box}
html{background:var(--bg)}
body{margin:0;background:var(--bg);color:var(--ink);font:400 16px/1.5 var(--sans)}
.wrap{max-width:1080px;margin:0 auto;padding:32px 16px 72px}
.top-row{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:16px}
h1{font:700 clamp(30px,5.2vw,46px)/1.04 var(--sans);letter-spacing:-0.025em;margin:0 0 12px}
.intro{max-width:64ch;color:var(--muted);margin:0}
button{font:inherit;color:inherit}
button:focus-visible{outline:2px solid var(--req);outline-offset:2px}
.theme{border:1px solid var(--line);background:transparent;border-radius:6px;padding:6px 10px;cursor:pointer;white-space:nowrap;margin-left:auto}
.top-row > div{flex:1 1 320px}
.runs{display:flex;flex-wrap:wrap;gap:12px 28px;margin:30px 0 22px}
.group h2{font:600 14px/1 var(--sans);color:var(--muted);margin:0 0 8px}
.group div{display:flex;flex-wrap:wrap;gap:8px}
.run{border:1px solid var(--line);background:transparent;border-radius:6px;padding:8px 12px;cursor:pointer}
.run[aria-pressed="true"]{background:var(--ink);color:var(--bg);border-color:var(--ink)}
.panel h2{font:700 clamp(22px,3.4vw,30px)/1.1 var(--sans);letter-spacing:-0.015em;margin:0 0 4px}
.meta{margin:0 0 12px;color:var(--muted);font-size:14px}
.note{max-width:70ch;margin:0 0 16px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 6px;padding:0;list-style:none}
.chip{padding:5px 11px;border:1px solid var(--line);border-radius:999px;font-size:14px}
.chip.alerted{border-color:var(--req);color:var(--ink)}
.chip.silent{border-style:dashed;border-color:var(--l5);color:var(--l5)}
.chip.absent{color:var(--muted);opacity:.7}
.stats{margin:0 0 22px;color:var(--muted);font-size:14px}
.lanes-head,.row{display:grid;grid-template-columns:92px 1fr 1fr;gap:12px}
.lanes-head{margin:0 0 8px;font:600 14px/1.2 var(--sans);color:var(--muted)}
.row{align-items:start;padding:6px 0;border-top:1px solid var(--line)}
.time{font:13px/1.3 var(--mono);color:var(--muted)}
.time .off{display:block;opacity:.8}
.card{display:block;width:100%;text-align:left;background:var(--panel);border:1px solid var(--line);border-left-width:4px;border-radius:6px;padding:9px 12px;cursor:pointer}
.card.req{border-left-color:var(--req)}
.card.l5{border-left-color:var(--l5)}
.card.l10{border-left-color:var(--l10)}
.card.l12{border-left-color:var(--l12)}
.card .top{display:flex;justify-content:space-between;gap:10px;align-items:baseline}
.card .t{font-weight:600}
.card .pill{font:12px/1 var(--mono);color:var(--muted);white-space:nowrap}
.card.l5 .pill{color:var(--l5)}
.card.l10 .pill{color:var(--l10)}
.card.l12 .pill{color:var(--l12)}
.card .s{font:13px/1.35 var(--mono);color:var(--muted);overflow-wrap:anywhere;margin-top:2px}
.card .detail{margin-top:8px;padding-top:8px;border-top:1px solid var(--line);font-size:14px;color:var(--muted)}
.card .detail[hidden]{display:none}
.silent{border:1px dashed var(--line);border-radius:6px;padding:9px 12px;color:var(--muted);font-size:14px;
  background:repeating-linear-gradient(135deg,transparent 0 7px,var(--hatch) 7px 8px)}
footer{margin-top:40px;color:var(--muted);font-size:14px;max-width:72ch}
footer p{margin:0 0 8px}
@media (max-width:760px){
  .lanes-head{display:none}
  .row{grid-template-columns:72px 1fr}
  .time{grid-row:1 / span 2}
  .cell{grid-column:2}
  .cell:empty{display:none}
  .cell::before{content:attr(data-lane);display:block;font-size:12px;color:var(--muted);margin-bottom:3px}
}
</style>
</head>
<body>
<div class="wrap">
  <div class="top-row">
    <div>
      <h1>Account takeover, run by run</h1>
      <p class="intro">A fictional Nigerian mobile-money app, built on stock OWASP Juice Shop and watched by Wazuh. I played the attacker from my own browser, and the SIM swap is assumed, not tested. Every event below is read from a file in the evidence folder. Select an event to see the detail.</p>
    </div>
    <button class="theme" id="theme" type="button">Switch theme</button>
  </div>
  <nav class="runs" id="runs" aria-label="Runs"></nav>
  <section class="panel" id="panel" aria-live="polite"></section>
  <footer>
    <p>What the log and Wazuh recorded is observed (class O). The story around it is scenario (class S). The custom rules match on source address and sequence, because the log has no consistent account identifier, so an attacker who changes address between steps would probably slip past. That is not tested.</p>
    <p>Generated from commit __COMMIT__ on __WHEN__ by scripts/make-timeline.py.</p>
  </footer>
</div>
<script>
(function () {
  var D = __DATA__;
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function pad(n) { return ('0' + n).slice(-2); }
  function fmt(s) { return '+' + pad(Math.floor(s / 60)) + ':' + pad(s % 60); }

  var nav = document.getElementById('runs');
  var panel = document.getElementById('panel');
  var buttons = {};

  D.groups.forEach(function (g) {
    var box = el('div', 'group');
    box.appendChild(el('h2', null, g.label));
    var inner = el('div');
    g.runs.forEach(function (key) {
      var b = el('button', 'run', D.runs[key].label);
      b.type = 'button';
      b.setAttribute('aria-pressed', 'false');
      b.addEventListener('click', function () { render(key); });
      buttons[key] = b;
      inner.appendChild(b);
    });
    box.appendChild(inner);
    nav.appendChild(box);
  });

  function card(kind, o) {
    var b = el('button', 'card ' + kind + (kind === 'alert' ? ' l' + o.level : ''));
    b.type = 'button';
    b.setAttribute('aria-expanded', 'false');
    var top = el('div', 'top');
    top.appendChild(el('span', 't', o.title));
    top.appendChild(el('span', 'pill', o.pill));
    b.appendChild(top);
    b.appendChild(el('div', 's', o.sub));
    var d = el('div', 'detail', o.detail);
    d.hidden = true;
    b.appendChild(d);
    b.addEventListener('click', function () {
      var open = b.getAttribute('aria-expanded') === 'true';
      b.setAttribute('aria-expanded', String(!open));
      d.hidden = open;
    });
    return b;
  }

  function render(key) {
    var run = D.runs[key];
    Object.keys(buttons).forEach(function (k) {
      buttons[k].setAttribute('aria-pressed', String(k === key));
    });
    panel.replaceChildren();
    panel.appendChild(el('h2', null, run.title));
    panel.appendChild(el('p', 'meta', run.evidence + ', window ' + run.window));
    panel.appendChild(el('p', 'note', run.note));

    var chips = el('ul', 'chips');
    run.chips.forEach(function (c) {
      var cls = c.state === 'alerted' ? 'alerted' : (c.state === 'silent' ? 'silent' : 'absent');
      var txt = c.name + ': ' + c.state;
      if (c.n > 0) txt += ' (' + c.alerts + ' alert' + (c.alerts === 1 ? '' : 's') + ' for ' + c.n + ' request' + (c.n === 1 ? '' : 's') + ')';
      chips.appendChild(el('li', 'chip ' + cls, txt));
    });
    panel.appendChild(chips);
    panel.appendChild(el('p', 'stats', run.stats.requests + ' key requests, ' + run.stats.alerts + ' Wazuh alerts' + (run.stats.top ? ', highest level ' + run.stats.top : '') + '.'));

    var head = el('div', 'lanes-head');
    head.appendChild(el('span', null, 'Time'));
    head.appendChild(el('span', null, 'What the app logged'));
    head.appendChild(el('span', null, 'What Wazuh raised'));
    panel.appendChild(head);

    run.rows.forEach(function (row) {
      var r = el('div', 'row');
      var t = el('div', 'time');
      t.appendChild(el('span', null, row.time));
      t.appendChild(el('span', 'off', fmt(row.off)));
      r.appendChild(t);
      var left = el('div', 'cell');
      left.setAttribute('data-lane', 'What the app logged');
      if (row.req) left.appendChild(card('req', row.req));
      var right = el('div', 'cell');
      right.setAttribute('data-lane', 'What Wazuh raised');
      if (row.alert) right.appendChild(card('alert', row.alert));
      else if (row.silent) right.appendChild(el('div', 'silent', row.silent));
      r.appendChild(left);
      r.appendChild(right);
      panel.appendChild(r);
    });
    if (history.replaceState) history.replaceState(null, '', '#' + key);
  }

  var root = document.documentElement;
  var mq = window.matchMedia('(prefers-color-scheme: dark)');
  document.getElementById('theme').addEventListener('click', function () {
    var cur = root.getAttribute('data-theme') || (mq.matches ? 'dark' : 'light');
    root.setAttribute('data-theme', cur === 'dark' ? 'light' : 'dark');
  });

  var start = location.hash.slice(1);
  render(D.runs[start] ? start : D.start);
})();
</script>
</body>
</html>
"""


def main():
    runs = {}
    groups = {"before": [], "after": []}
    for key, title, group in mr.SLICES:
        runs[key] = build_run(key, title, group)
        groups[group].append(key)
    data = {"groups": [{"label": GROUP_LABEL[g], "runs": groups[g]} for g in ("before", "after")],
            "runs": runs, "start": "s6-reset-and-spend"}
    blob = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    git = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip() or "unknown"
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    html = TEMPLATE.replace("__DATA__", blob).replace("__COMMIT__", git).replace("__WHEN__", when)
    path = mr.OUT / "timeline.html"
    path.write_text(html)
    n = sum(len(r["rows"]) for r in runs.values())
    print(f"Wrote {path} ({len(html) // 1024} KB, {len(runs)} runs, {n} rows).")


if __name__ == "__main__":
    main()