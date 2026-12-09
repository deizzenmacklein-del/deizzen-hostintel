"""Report generation (TXT, PDF, CSV)."""
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.lib import colors
import io


def text_to_pdf(title, text):
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    width, height = letter
    y = height - 50
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, y, title)
    y -= 25
    c.setFont("Courier", 9)
    for line in text.split("\n"):
        if y < 50:
            c.showPage()
            y = height - 50
            c.setFont("Courier", 9)
        # wrap long lines
        if len(line) > 110:
            for i in range(0, len(line), 110):
                c.drawString(50, y, line[i:i+110])
                y -= 12
                if y < 50:
                    c.showPage()
                    y = height - 50
                    c.setFont("Courier", 9)
        else:
            c.drawString(50, y, line)
            y -= 12
    c.save()
    buf.seek(0)
    return buf.read()


def txt_bytes(text):
    return text.encode("utf-8")
