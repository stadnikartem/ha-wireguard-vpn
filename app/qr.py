"""QR-коды конфигов: PNG и SVG без внешних зависимостей (vendored segno)."""
import io
import sys
from pathlib import Path

APP = Path(__file__).resolve().parent
VENDOR = APP / "vendor"
if str(VENDOR) not in sys.path:
    sys.path.insert(0, str(VENDOR))

import segno  # noqa: E402


def _make(text):
    return segno.make(text, error="m", micro=False, boost_error=False)


def png(text, scale=6):
    buf = io.BytesIO()
    _make(text).save(buf, kind="png", scale=scale, border=4, dark="#000000", light="#ffffff")
    return buf.getvalue()


def svg(text, scale=6):
    buf = io.BytesIO()
    _make(text).save(buf, kind="svg", scale=scale, border=4, dark="#000000",
                     xmldecl=True, svgclass=None, lineclass=None, omitsize=False)
    return buf.getvalue()
