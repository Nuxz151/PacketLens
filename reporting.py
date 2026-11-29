"""Local HTML and PDF reports for PacketLens (no external resources)."""

from datetime import datetime
from html import escape
from pathlib import Path


def summarize(samples):
    if not samples:
        return dict(count=0, avg_down=0, avg_up=0, peak_down=0, peak_up=0)
    return dict(
        count=len(samples),
        avg_down=sum(s["rx_Bps"] for s in samples) / len(samples),
        avg_up=sum(s["tx_Bps"] for s in samples) / len(samples),
        peak_down=max(s["rx_Bps"] for s in samples),
        peak_up=max(s["tx_Bps"] for s in samples),
    )


def _chart_points(samples, key, width, height):
    values = [sample[key] for sample in samples[-120:]]
    if not values:
        return ""
    top = max(1.0, *[s["rx_Bps"] for s in samples[-120:]],
              *[s["tx_Bps"] for s in samples[-120:]])
    return " ".join(
        f"{i * width / max(1, len(values) - 1):.2f},{height - height * value / top:.2f}"
        for i, value in enumerate(values)
    )


def save_html(path, samples, alerts):
    stats = summarize(samples)
    rx_line = _chart_points(samples, "rx_Bps", 850, 185)
    tx_line = _chart_points(samples, "tx_Bps", 850, 185)
    rows = "".join(f"<li>{escape(str(event))}</li>" for event in alerts[-30:])
    html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>PacketLens Report</title>
<style>body{{font-family:system-ui,sans-serif;max-width:960px;margin:40px auto;
background:#0a1117;color:#dbe9ed;padding:24px}}h1{{color:#4ce3bd}}
section{{background:#111e26;border-radius:16px;padding:24px;margin:20px 0}}
.metrics{{display:flex;flex-wrap:wrap;gap:25px}}.metrics div{{min-width:170px}}
strong{{font-size:25px;color:#fff}}small{{color:#a6bcc5}}
svg{{width:100%;height:auto;background:#08141b;border-radius:10px}}
li{{margin:9px 0}}@media print{{body{{background:white;color:black}}
section{{background:#eee}}strong{{color:black}}}}</style></head>
<body><h1>PACKETLENS / NETWORK REPORT</h1><small>{escape(datetime.now().isoformat(timespec='seconds'))}</small>
<section><h2>Session summary</h2><div class="metrics">
<div><strong>{stats['count']}</strong><br><small>Samples</small></div>
<div><strong>{stats['peak_down']/1024:.1f} KiB/s</strong><br><small>Peak download</small></div>
<div><strong>{stats['peak_up']/1024:.1f} KiB/s</strong><br><small>Peak upload</small></div></div></section>
<section><h2>Traffic over time</h2><svg viewBox="0 0 850 185" role="img" aria-label="Transfer speeds">
<polyline points="{rx_line}" fill="none" stroke="#4ce3bd" stroke-width="3"/>
<polyline points="{tx_line}" fill="none" stroke="#ffaf4e" stroke-width="3"/>
</svg><small>Green: download • Orange: upload</small></section>
<section><h2>Local alerts</h2><ul>{rows or '<li>No alerts recorded in this session.</li>'}</ul></section>
<small>Generated locally by PacketLens. No capture payloads included.</small></body></html>"""
    Path(path).write_text(html, encoding="utf-8")


def save_pdf(path, samples, alerts):
    try:
        from reportlab.lib.colors import HexColor
        from reportlab.pdfgen.canvas import Canvas
    except ImportError as exc:
        raise RuntimeError("Install python-reportlab to export PDF reports.") from exc
    stats = summarize(samples)
    c = Canvas(str(path), pagesize=(595, 842))
    c.setTitle("PacketLens Network Report")
    c.setFillColor(HexColor("#0c1720"))
    c.rect(0, 0, 595, 842, fill=1, stroke=0)
    c.setFillColor(HexColor("#50dfb8"))
    c.setFont("Helvetica-Bold", 20)
    c.drawString(42, 786, "PACKETLENS / NETWORK REPORT")
    c.setFillColor(HexColor("#d9e8ee"))
    c.setFont("Helvetica", 10)
    c.drawString(42, 760, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    labels = [
        f"Samples: {stats['count']}",
        f"Peak download: {stats['peak_down']/1024:.1f} KiB/s",
        f"Peak upload: {stats['peak_up']/1024:.1f} KiB/s",
    ]
    c.setFont("Helvetica", 12)
    for i, line in enumerate(labels):
        c.drawString(42, 708 - i * 24, line)
    c.setFillColor(HexColor("#162b35"))
    c.roundRect(42, 398, 510, 224, 8, fill=1, stroke=0)
    values = samples[-120:]
    top = max([1] + [max(float(row["rx_Bps"]), float(row["tx_Bps"])) for row in values])
    for key, color in (("rx_Bps", "#50dfb8"), ("tx_Bps", "#ffaf4e")):
        c.setStrokeColor(HexColor(color))
        c.setLineWidth(2)
        path_obj = c.beginPath()
        for i, row in enumerate(values):
            x = 53 + i * 487 / max(1, len(values)-1)
            y = 418 + float(row[key]) / top * 183
            if i == 0:
                path_obj.moveTo(x, y)
            else:
                path_obj.lineTo(x, y)
        c.drawPath(path_obj)
    c.setFillColor(HexColor("#d9e8ee"))
    c.setFont("Helvetica-Bold", 13)
    c.drawString(42, 367, "Recent alerts")
    c.setFont("Helvetica", 10)
    for i, alert in enumerate(alerts[-12:]):
        # Helvetica's built-in glyph set is ASCII-oriented; report remains readable.
        ascii_alert = str(alert).encode("ascii", "replace").decode("ascii")[:95]
        c.drawString(42, 343 - i * 18, ascii_alert)
    if not alerts:
        c.drawString(42, 343, "No alerts recorded.")
    c.setFillColor(HexColor("#7d9ba6"))
    c.setFont("Helvetica", 9)
    c.drawString(42, 43, "Local summary only - no packet payloads or browsing history")
    c.showPage()
    c.save()
