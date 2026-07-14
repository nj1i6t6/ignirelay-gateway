"""Field-join QR payloads + server-side SVG rendering (E6 cloud console).

Single source for the A7 `IGNI1` five-segment join-code payload so the CLI
(`field-add`, terminal print) and the E6 console QR endpoints emit **byte-
identical** codes. The format is the frozen A7 codec
(`ignirelay_app/lib/app/services/field_qr_codec.dart`):

    IGNI1:<base64url(secret 32B, padding stripped)>:<urlencode(name)>
         [:<urlencode(cloud_base_url)>[:<urlencode(staff_invite_token)>]]

The secret rides the QR itself — that is the whole point of a join code (the
member scans it to obtain the field secret and join). The QR is a ONE-TIME
issuance artefact: it is rendered only by the CLI at `field-add` /
`staff-token-rotate` (`--qr-out`, mode-600 poster files), never by any HTTP
read path. §12.4 is explicit that `field_join_secret` has "no read-back
endpoint at all"; the web console shows issuance *status* only, never the
secret/token as text/URL/localStorage/DOM.

QR rendering uses **segno** (pure-Python, zero-dependency, native SVG output) —
MASTER_EXECUTION_PLAN 附錄 F addition for E6 (documented deviation; the plan
whitelists a QR library for this task, "使用成熟 QR library、不可手刻 QR
algorithm"). We never hand-roll the QR algorithm.
"""

from __future__ import annotations

import base64
import io
import urllib.parse

import segno

QR_PREFIX = "IGNI1"


def _b64url_secret(secret: bytes) -> str:
    """base64url of the 32-byte secret with padding stripped (the A7 codec
    tolerates stripped padding on decode)."""
    return base64.urlsafe_b64encode(secret).rstrip(b"=").decode()


def member_qr_payload(secret: bytes, name: str, base_url: str) -> str:
    """The member join code (`IGNI1:secret:name:base`). `base_url` is the
    server's public `https://` base; the App POSTs its join there (E4)."""
    return (f"{QR_PREFIX}:{_b64url_secret(secret)}:"
            f"{urllib.parse.quote(name)}:{urllib.parse.quote(base_url)}")


def staff_qr_payload(secret: bytes, name: str, base_url: str,
                     staff_token: str) -> str:
    """The staff join code — the member code plus the staff invite token
    (seg4). seg4 requires seg3, so a non-empty `base_url` is required."""
    return (f"{member_qr_payload(secret, name, base_url)}:"
            f"{urllib.parse.quote(staff_token)}")


def render_qr_svg(payload: str) -> str:
    """A standalone, inlineable SVG QR for `payload`. Black on white for maximum
    scanner + print reliability (a QR is a scanned artefact, not themed UI — it
    is served as image/svg+xml and is not part of the webapp color-token
    surface). Error-correction level M balances density and print robustness."""
    qr = segno.make(payload, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="svg", scale=6, border=4, dark="#000000", light="#ffffff",
            xmldecl=False, svgns=True, nl=False)
    return buf.getvalue().decode("utf-8")
