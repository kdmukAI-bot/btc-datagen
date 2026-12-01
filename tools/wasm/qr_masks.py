"""Write tools/wasm/qr_masks.json: the QR masks two real encoders choose for a fixed
sample of payloads, for tools/wasm/roundtrip_test.mjs to hold the site's encoder to.

Every QR can be drawn with any of eight masks, and all eight decode to the same data,
but a scanner can read which one a symbol uses. Each library picks its mask by its own
reading of the penalty rules, so the mask shows which library drew a QR. The site
draws two kinds of QR whose source a SeedSigner could check:

- Sparrow's, drawn with ZXing: the random-key check's transaction frames and
  multisig descriptor. Masks from ZXing itself, the release Sparrow ships, run in a
  JDK container (Docker) from Maven Central's jar, checked against a pinned hash.
- A SeedSigner's SeedQR, drawn with python-qrcode for the user to copy by hand: the
  check's test key. Masks from python-qrcode as this project pins it. SeedSigner
  0.8.6 pins the same release, 7.3.1; its dev branch pins 8.0, which chooses the same
  masks.

The payloads are not stored. Both this script and the test make them from SHA-256 of
a label and an index, so the file stays small: one digit per payload. Text like an
upper-cased UR part spans QR versions 1 to about 22 and is checked against both
libraries; SeedQR payloads (12 and 24 words, standard and compact) against
python-qrcode.

Regenerate when Sparrow moves to another ZXing release or SeedSigner to another
python-qrcode release:

    python -m tools.wasm.qr_masks
"""
import hashlib
import importlib.metadata
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import qrcode
from qrcode.constants import ERROR_CORRECT_L

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "qr_masks.json")

# Sparrow 2.5.7's build.gradle: com.google.zxing:javase:3.5.4, which pulls in core
ZXING_VERSION = "3.5.4"
ZXING_JAR_URL = ("https://repo1.maven.org/maven2/com/google/zxing/core/"
                 + ZXING_VERSION + "/core-" + ZXING_VERSION + ".jar")
ZXING_JAR_SHA256 = "71de5d89341b5fcf5dd89da7f44e84d825d0e084cdf3ec77c9abe26b0f0ceb13"
JDK_IMAGE = "eclipse-temurin:21-jdk"

UR_COUNT = 1000
SEEDQR_COUNT = 1000
WORDLIST_SIZE = 2048


def stream(label: str, n: int) -> bytes:
    """n bytes from SHA-256 of "<label>/<counter>". tools/wasm/roundtrip_test.mjs has
    the same function, so both sides make the same payloads."""
    out, counter = b"", 0
    while len(out) < n:
        out += hashlib.sha256((label + "/" + str(counter)).encode()).digest()
        counter += 1
    return out[:n]


def ur_payload(i: int) -> str:
    """Text shaped like an upper-cased UR part: a header, then 1 to 1000 letters."""
    b = stream("qr-mask ur " + str(i), 1004)
    length = 1 + int.from_bytes(b[0:2], "big") % 1000
    letters = "".join(chr(65 + x % 26) for x in b[4:4 + length])
    return "UR:CRYPTO-PSBT/" + str(1 + b[2] % 250) + "-" + str(1 + b[3] % 60) + "/" + letters


def seedqr_payload(i: int):
    """A SeedQR payload, cycling through 12-word standard, 24-word standard, 12-word
    compact, and 24-word compact: four digits per word index, or raw entropy bytes."""
    kind = i % 4
    words = 12 if kind % 2 == 0 else 24
    b = stream("qr-mask seedqr " + str(i), 2 * words)
    if kind < 2:
        return "".join("%04d" % (int.from_bytes(b[2 * k:2 * k + 2], "big") % WORDLIST_SIZE)
                       for k in range(words))
    return b[:16 if words == 12 else 32]


def python_qrcode_mask(payload) -> int:
    """The mask python-qrcode picks, called the way SeedSigner's helpers/qr.py does."""
    qr = qrcode.QRCode(version=1, error_correction=ERROR_CORRECT_L)
    qr.add_data(payload)
    qr.make(fit=True)
    return qr.best_mask_pattern()


def zxing_masks(payloads: list) -> list:
    with tempfile.TemporaryDirectory() as work:
        jar = os.path.join(work, "zxing-core.jar")
        with urllib.request.urlopen(ZXING_JAR_URL) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != ZXING_JAR_SHA256:
            raise SystemExit("ZXing jar from Maven Central does not match the pinned hash")
        with open(jar, "wb") as f:
            f.write(data)
        with open(os.path.join(HERE, "ZxingMasks.java")) as src, \
                open(os.path.join(work, "ZxingMasks.java"), "w") as dst:
            dst.write(src.read())
        with open(os.path.join(work, "payloads.txt"), "w") as f:
            f.write("\n".join(payloads) + "\n")
        subprocess.run(["docker", "run", "--rm", "-v", work + ":/w", "-w", "/w", JDK_IMAGE,
                        "java", "-cp", "zxing-core.jar", "ZxingMasks.java",
                        "payloads.txt", "masks.txt"], check=True)
        with open(os.path.join(work, "masks.txt")) as f:
            masks = [int(line) for line in f.read().split()]
    if len(masks) != len(payloads):
        raise SystemExit("ZXing returned %d masks for %d payloads"
                         % (len(masks), len(payloads)))
    return masks


def digits(masks) -> str:
    return "".join(str(m) for m in masks)


def main():
    ur = [ur_payload(i) for i in range(UR_COUNT)]
    seedqrs = [seedqr_payload(i) for i in range(SEEDQR_COUNT)]
    fixture = {
        "about": "Masks real encoders choose for payloads made as tools/wasm/qr_masks.py "
                 "makes them; see that file.",
        "zxing": ZXING_VERSION,
        "python_qrcode": importlib.metadata.version("qrcode"),
        "ur": {"count": UR_COUNT,
               "zxing": digits(zxing_masks(ur)),
               "python_qrcode": digits(python_qrcode_mask(p) for p in ur)},
        "seedqr": {"count": SEEDQR_COUNT,
                   "python_qrcode": digits(python_qrcode_mask(p) for p in seedqrs)},
    }
    with open(OUT, "w") as f:
        json.dump(fixture, f, indent=1)
        f.write("\n")
    print("wrote %s: %d UR-like payloads, %d SeedQRs" % (OUT, UR_COUNT, SEEDQR_COUNT))


if __name__ == "__main__":
    main()
