# core/report.py — structured findings + JSON/HTML report builder

import html
import json
import time


class Report:
    """Collects per-module findings and renders JSON + self-contained HTML."""

    def __init__(self, target, target_type="domain"):
        self.target = target
        self.target_type = target_type
        self.started = time.strftime("%Y-%m-%d %H:%M:%S")
        self.sections = []  # [(module, title, seconds, findings, error)]

    def add(self, module, title, seconds, findings, error=""):
        self.sections.append({"module": module, "title": title,
                              "seconds": round(seconds, 2), "findings": findings,
                              "error": str(error)[:200]})

    def to_json(self):
        return {"tool": "osintforge", "version": "1.0",
                "target": self.target, "type": self.target_type,
                "started": self.started, "sections": self.sections,
                "ethics": "OSINT only — public data, authorized use"}

    def count(self):
        return sum(len(s["findings"]) for s in self.sections)

    def to_html(self):
        e = html.escape
        rows = []
        for s in self.sections:
            chips = []
            for f in s["findings"]:
                if isinstance(f, dict):
                    parts = [f"<b>{e(str(k))}</b>={e(str(v))}" for k, v in f.items()]
                    chips.append("<div class='f'>" + " ".join(parts) + "</div>")
                else:
                    val = e(str(f))
                    if val.startswith(("http://", "https://")):
                        val = f"<a href='{val}' target='_blank' rel='noopener'>{val}</a>"
                    chips.append(f"<div class='f'>{val}</div>")
            error = f"<div class='err'>error: {e(s['error'])}</div>" if s["error"] else ""
            rows.append(f"""
<div class='sec'>
  <h2>{e(s['title'])} <span class='meta'>{s['module']} · {len(s['findings'])} findings · {s['seconds']}s</span></h2>
  <div class='fs'>{''.join(chips) or "<div class='f none'>no findings</div>"}</div>{error}
</div>""")
        return f"""<!doctype html><html><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<title>osintforge report — {e(self.target)}</title><style>
:root{{color-scheme:dark}}body{{background:#0b0e14;color:#c9d1d9;font:14px/1.55 ui-monospace,Menlo,Consolas,monospace;margin:0;padding:24px}}
h1{{color:#e6edf3;font-size:20px}}h1 span{{color:#f85149}}.sub{{color:#8b949e;margin-bottom:18px}}
.sec{{border:1px solid #21262d;border-radius:8px;padding:14px 16px;margin:12px 0;background:#0d1117}}
h2{{font-size:15px;color:#ff7b72;margin:0 0 8px}}.meta{{color:#8b949e;font-weight:400;font-size:12px}}
.f{{padding:3px 10px;border-left:3px solid #1f6feb;margin:4px 0;background:#161b22;border-radius:3px;word-break:break-all}}
.f.none{{border-color:#30363d;color:#8b949e}}a{{color:#58a6ff}}
.err{{color:#f85149;margin-top:6px;font-size:12px}}footer{{color:#8b949e;margin-top:22px;font-size:12px}}
</style></head><body>
<h1>osintforge report — <span>{e(self.target)}</span></h1>
<div class='sub'>{self.target_type} · {self.count()} findings · started {self.started} · {len(self.sections)} modules</div>
{''.join(rows)}
<footer>osintforge 1.0 — passive/semi-passive OSINT for ethical hacking &amp; bug bounty. Use only against assets you are authorized to assess.</footer>
</body></html>"""
