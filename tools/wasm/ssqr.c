/* ssqr.c: the whole C surface the demo site talks to, in one WASM module.
 *
 * Five jobs, four upstream libraries:
 *
 *   UR encode   (cUR)       generate ur:crypto-psbt frames forever, the way a
 *                           real fountain encoder does, instead of replaying a
 *                           finite tail baked at build time.
 *   UR decode   (cUR)       reassemble the SIGNED PSBT the SeedSigner shows on
 *                           its screen, with live progress while it arrives.
 *   QR encode   (qrcodegen) rasterize each generated frame at Sparrow's exact
 *                           ZXing settings, mask choice included, and each
 *                           SeedQR with the mask a SeedSigner would draw.
 *   QR decode   (k_quirc)   read the device's screen through the phone camera.
 *   Verify      (libsecp256k1, secp256k1-zkp @ d9560e0)
 *                           check each ECDSA and Schnorr signature the device
 *                           hands back.
 *
 * Why these libraries and not JS equivalents: cUR is the codec the ESP32
 * firmware runs and k_quirc is the decoder it scans with, so the browser is
 * exercising the same code the hardware does rather than something merely
 * compatible. qrcodegen is here because it exposes the knobs Sparrow's ZXing
 * call actually uses (fixed EC level with NO automatic boost, smallest fitting
 * version) and lets the mask be forced, so the mask can be chosen by ZXing's
 * rules or python-qrcode's rather than qrcodegen's own (see SSQR_MASK_ZXING).
 * tools/wasm/roundtrip_test.mjs holds the result to both libraries' real
 * choices. And a signature verifier belongs in libsecp256k1, the
 * library Bitcoin Core verifies with, not in a JavaScript reimplementation of the
 * curve; this is the commit both embit 0.8.0 and the ESP32 firmware build it from.
 *
 * Calling convention notes for the JS side (site/ssqr.js):
 *   - Anything that returns a buffer writes it to a module-level slot and
 *     returns its length; a companion _ptr() accessor gives the address. Out
 *     parameters through double pointers are miserable from ccall, and the
 *     alternative (malloc per call) leaks the moment an exception unwinds.
 *   - Strings coming back from cUR ARE malloc'd by cUR and must be released
 *     with ssqr_free().
 */

#include <emscripten.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "k_quirc.h"
#include "qrcodegen.h"
#include "secp256k1.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_schnorrsig.h"
#include "types/psbt.h"
#include "ur_decoder.h"
#include "ur_encoder.h"

/* Sparrow's MIN_FRAGMENT_LENGTH. Mirrors MIN_FRAGMENT_BYTES in
 * tools/build_site.py; the two must agree or the browser and the build-time
 * verifier partition the message differently. */
#define SSQR_MIN_FRAGMENT_LEN 10

EMSCRIPTEN_KEEPALIVE
void ssqr_free(void *p) { free(p); }

/* ---------- UR encoder ---------------------------------------------------- */

/* Build an encoder over a raw (binary) PSBT, wrapped as crypto-psbt CBOR.
 *
 * `first_seq_num` is 0 in normal use. It exists so the parity test can start a
 * second encoder mid-stream and confirm the fountain is a pure function of the
 * sequence number rather than of encoder history. */
EMSCRIPTEN_KEEPALIVE
ur_encoder_t *ssqr_enc_new(const uint8_t *psbt_bytes, int psbt_len,
                           int max_fragment_len, int first_seq_num) {
  if (!psbt_bytes || psbt_len <= 0 || max_fragment_len <= 0)
    return NULL;

  psbt_data_t *psbt = psbt_new(psbt_bytes, (size_t)psbt_len);
  if (!psbt)
    return NULL;

  size_t cbor_len = 0;
  uint8_t *cbor = psbt_to_cbor(psbt, &cbor_len);
  psbt_free(psbt);
  if (!cbor)
    return NULL;

  /* ur_encoder_new partitions the payload into its own fragment storage, so the
   * CBOR buffer is ours to release immediately. */
  ur_encoder_t *enc =
      ur_encoder_new("crypto-psbt", cbor, cbor_len, (size_t)max_fragment_len,
                     (uint32_t)first_seq_num, SSQR_MIN_FRAGMENT_LEN);
  free(cbor);
  return enc;
}

EMSCRIPTEN_KEEPALIVE
int ssqr_enc_seq_len(ur_encoder_t *enc) {
  return enc ? (int)ur_encoder_seq_len(enc) : 0;
}

EMSCRIPTEN_KEEPALIVE
int ssqr_enc_is_single_part(ur_encoder_t *enc) {
  return (enc && ur_encoder_is_single_part(enc)) ? 1 : 0;
}

/* Returns a malloc'd NUL-terminated UR part string; release with ssqr_free. */
EMSCRIPTEN_KEEPALIVE
char *ssqr_enc_next_part(ur_encoder_t *enc) {
  char *part = NULL;
  if (!enc || !ur_encoder_next_part(enc, &part))
    return NULL;
  return part;
}

EMSCRIPTEN_KEEPALIVE
void ssqr_enc_free(ur_encoder_t *enc) { ur_encoder_free(enc); }

/* ---------- UR decoder ---------------------------------------------------- */

EMSCRIPTEN_KEEPALIVE
ur_decoder_t *ssqr_dec_new(void) { return ur_decoder_new(); }

/* Returns ur_decoder_state_t. NOTE for the JS side: UR_DECODER_OK == 0, so this
 * must never be read as a boolean: 0 means finished, not failed. */
EMSCRIPTEN_KEEPALIVE
int ssqr_dec_receive(ur_decoder_t *dec, const char *part) {
  return (int)ur_decoder_receive_part(dec, part);
}

EMSCRIPTEN_KEEPALIVE
int ssqr_dec_state(ur_decoder_t *dec) {
  return (int)ur_decoder_get_state(dec);
}

EMSCRIPTEN_KEEPALIVE
int ssqr_dec_expected(ur_decoder_t *dec) {
  return dec ? (int)ur_decoder_expected_part_count(dec) : 0;
}

/* Unique pure fragments recovered, including ones solved out of mixed frames,
 * which is why this can exceed the number of pure frames actually seen. */
EMSCRIPTEN_KEEPALIVE
int ssqr_dec_received(ur_decoder_t *dec) {
  return dec ? (int)ur_decoder_received_parts_count(dec) : 0;
}

EMSCRIPTEN_KEEPALIVE
int ssqr_dec_processed(ur_decoder_t *dec) {
  return dec ? (int)ur_decoder_processed_parts_count(dec) : 0;
}

/* Weighted estimate (0..1): gives partial credit for fragments that are so far
 * only present inside mixed frames, so the progress bar keeps moving during the
 * fountain tail instead of sitting still. */
EMSCRIPTEN_KEEPALIVE
double ssqr_dec_percent(ur_decoder_t *dec) {
  return dec ? (double)ur_decoder_estimated_percent_complete_weighted(dec) : 0.0;
}

EMSCRIPTEN_KEEPALIVE
const char *ssqr_dec_type(ur_decoder_t *dec) {
  ur_result_t *result = dec ? ur_decoder_get_result(dec) : NULL;
  return result ? result->type : NULL;
}

static uint8_t *g_psbt = NULL;
static int g_psbt_len = 0;

/* Unwrap the decoded crypto-psbt CBOR into a raw PSBT. Returns its length (or
 * -1), with the bytes at ssqr_dec_psbt_ptr(). Valid until the next call. */
EMSCRIPTEN_KEEPALIVE
int ssqr_dec_psbt(ur_decoder_t *dec) {
  free(g_psbt);
  g_psbt = NULL;
  g_psbt_len = 0;

  ur_result_t *result = dec ? ur_decoder_get_result(dec) : NULL;
  if (!result)
    return -1;

  psbt_data_t *psbt = psbt_from_cbor(result->cbor_data, result->cbor_len);
  if (!psbt)
    return -1;

  size_t len = 0;
  const uint8_t *data = psbt_get_data(psbt, &len);
  if (data && len) {
    g_psbt = malloc(len);
    if (g_psbt) {
      memcpy(g_psbt, data, len);
      g_psbt_len = (int)len;
    }
  }
  psbt_free(psbt);
  return g_psbt ? g_psbt_len : -1;
}

EMSCRIPTEN_KEEPALIVE
const uint8_t *ssqr_dec_psbt_ptr(void) { return g_psbt; }

EMSCRIPTEN_KEEPALIVE
void ssqr_dec_free(ur_decoder_t *dec) { ur_decoder_free(dec); }

/* ---------- QR encode ----------------------------------------------------- */

/* Version 40 is 177x177. The site never gets near it (UR frames land around
 * version 10-20), but sizing to the format maximum means a density slider can
 * never walk off the end of the buffer. */
#define SSQR_MAX_MODULES 177
#define SSQR_BITS_BYTES ((SSQR_MAX_MODULES * SSQR_MAX_MODULES + 7) / 8)

static int ssqr_qr_pack(void);
static uint8_t g_qr[qrcodegen_BUFFER_LEN_MAX];
static uint8_t g_qr_try[qrcodegen_BUFFER_LEN_MAX];
static uint8_t g_qr_scratch[qrcodegen_BUFFER_LEN_MAX];
static uint8_t g_qr_bits[SSQR_BITS_BYTES];
static uint8_t g_grid[SSQR_MAX_MODULES * SSQR_MAX_MODULES];   /* 1 = dark, row-major */
static int g_qr_version = 0;
static int g_qr_mask = -1;

/* Whose mask choice a symbol reproduces. All eight masks decode to the same data, but
 * a scanner reads the mask from the symbol's format bits (k_quirc returns it with the
 * data), so a QR whose mask its supposed source would never have picked gives itself
 * away to firmware that re-encodes what it scanned and compares. The random-key check
 * must not be recognizable that way:
 *
 *   SSQR_MASK_ZXING          ZXing 3.5.4, which Sparrow draws every QR with: the
 *                            transaction frames and the multisig descriptor.
 *   SSQR_MASK_PYTHON_QRCODE  python-qrcode, which a SeedSigner draws a SeedQR with
 *                            for the user to copy by hand: the test key's SeedQR.
 *
 * qrcodegen's own choice matches neither (on random check-mode sessions, 39% of
 * transaction frames and 55-60% of SeedQRs came out with a different mask). So each
 * symbol is encoded under all eight masks and scored with the chosen library's
 * penalty rules, keeping the lowest score and, on a tie, the lower mask number, as
 * both libraries do. tools/wasm/qr_masks.json holds both libraries' real choices for
 * a sample of payloads, and tools/wasm/roundtrip_test.mjs holds this code to them. */
#define SSQR_MASK_ZXING 0
#define SSQR_MASK_PYTHON_QRCODE 1

/* Module `pos` along row `line` (horizontal) or column `line` (vertical). */
static inline int qr_at(const uint8_t *g, int n, int line, int pos, int horizontal) {
  return horizontal ? g[line * n + pos] : g[pos * n + line];
}

/* Rule 1, the same in both libraries: 3 for each run of five or more same-colored
 * modules in a row or column, plus 1 for each module past five. */
static int penalty_runs(const uint8_t *g, int n) {
  int penalty = 0;
  for (int h = 0; h < 2; h++) {
    for (int line = 0; line < n; line++) {
      int run = 0, prev = -1;
      for (int pos = 0; pos < n; pos++) {
        const int bit = qr_at(g, n, line, pos, h);
        if (bit == prev) {
          run++;
        } else {
          if (run >= 5)
            penalty += 3 + (run - 5);
          run = 1;
          prev = bit;
        }
      }
      if (run >= 5)
        penalty += 3 + (run - 5);
    }
  }
  return penalty;
}

/* Rule 2, the same in both libraries: 3 for each 2x2 block of one color. */
static int penalty_blocks(const uint8_t *g, int n) {
  int blocks = 0;
  for (int y = 0; y < n - 1; y++) {
    for (int x = 0; x < n - 1; x++) {
      const uint8_t v = g[y * n + x];
      if (v == g[y * n + x + 1] && v == g[(y + 1) * n + x] && v == g[(y + 1) * n + x + 1])
        blocks++;
    }
  }
  return 3 * blocks;
}

/* Whether modules from..to-1 along a line are all light. A span that leaves the
 * symbol counts as not light, as in ZXing's MaskUtil.isWhiteHorizontal. */
static bool zxing_light(const uint8_t *g, int n, int line, int h, int from, int to) {
  if (from < 0 || to > n)
    return false;
  for (int pos = from; pos < to; pos++) {
    if (qr_at(g, n, line, pos, h))
      return false;
  }
  return true;
}

/* Rule 3, ZXing's reading (MaskUtil.applyMaskPenaltyRule3): 40 for each dark-light-
 * dark-dark-dark-light-dark run with four light modules, inside the symbol, on at
 * least one side. A run with light space on both sides counts once. */
static int zxing_finder_like(const uint8_t *g, int n) {
  static const uint8_t core[7] = {1, 0, 1, 1, 1, 0, 1};
  int count = 0;
  for (int h = 0; h < 2; h++) {
    for (int line = 0; line < n; line++) {
      for (int pos = 0; pos + 6 < n; pos++) {
        int k = 0;
        while (k < 7 && qr_at(g, n, line, pos + k, h) == core[k])
          k++;
        if (k == 7 && (zxing_light(g, n, line, h, pos - 4, pos)
                       || zxing_light(g, n, line, h, pos + 7, pos + 11)))
          count++;
      }
    }
  }
  return 40 * count;
}

/* Rule 3, python-qrcode's reading (util._lost_point_level3): 40 for each 11-module
 * window, inside the symbol, reading 10111010000 or 00001011101. A run with light
 * space on both sides matches twice. */
static int pyqrcode_finder_like(const uint8_t *g, int n) {
  static const uint8_t before[11] = {0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1};
  static const uint8_t after[11] = {1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0};
  int count = 0;
  for (int h = 0; h < 2; h++) {
    for (int line = 0; line < n; line++) {
      for (int pos = 0; pos + 10 < n; pos++) {
        bool is_before = true, is_after = true;
        for (int k = 0; k < 11; k++) {
          const int bit = qr_at(g, n, line, pos + k, h);
          is_before = is_before && bit == before[k];
          is_after = is_after && bit == after[k];
        }
        if (is_before || is_after)
          count++;
      }
    }
  }
  return 40 * count;
}

static int dark_modules(const uint8_t *g, int n) {
  int dark = 0;
  for (int i = 0; i < n * n; i++)
    dark += g[i];
  return dark;
}

/* Rule 4, ZXing's reading: 10 for each full 5% the dark share is away from half. */
static int zxing_balance(const uint8_t *g, int n) {
  const int total = n * n;
  const int off = abs(dark_modules(g, n) * 2 - total);
  return off * 10 / total * 10;
}

/* Rule 4, python-qrcode's reading: the same rule worked in floating point, which at an
 * exact multiple of 5% can land just under the line (a 0.4 share of dark modules comes
 * out at 40.00000000000001%, one step short of 10% off). WASM doubles are IEEE 754
 * like Python's floats, so the same operations in the same order give the same
 * answer. One operation per statement keeps the compiler from fusing a multiply and
 * an add. */
static int pyqrcode_balance(const uint8_t *g, int n) {
  const double share = (double)dark_modules(g, n) / (double)(n * n);
  double off = share * 100;
  off = off - 50;
  if (off < 0)
    off = -off;
  off = off / 5;
  return (int)off * 10;
}

/* python-qrcode scores each mask on a draft drawn with test=True, where the format
 * bits, the always-dark module beside them, and the version bits are left light
 * (QRCode.setup_type_info and setup_type_number). Blank the same modules here. */
static void pyqrcode_blank(uint8_t *g, int n) {
  for (int i = 0; i <= 8; i++) {
    if (i == 6)
      continue;                                  /* the timing pattern stays */
    g[i * n + 8] = 0;                            /* column 8 beside the top-left finder */
    g[8 * n + i] = 0;                            /* row 8 beside it */
  }
  for (int i = 0; i < 7; i++)
    g[(n - 1 - i) * n + 8] = 0;                  /* column 8 beside the bottom-left one */
  for (int i = 0; i < 8; i++)
    g[8 * n + (n - 1 - i)] = 0;                  /* row 8 beside the top-right one */
  g[(n - 8) * n + 8] = 0;                        /* the always-dark module */
  if (n >= 45) {                                 /* version 7 and up */
    for (int i = 0; i < 6; i++) {
      for (int j = n - 11; j < n - 8; j++) {
        g[i * n + j] = 0;
        g[j * n + i] = 0;
      }
    }
  }
}

static int mask_penalty(const uint8_t qr[], int style) {
  const int n = qrcodegen_getSize(qr);
  for (int y = 0; y < n; y++) {
    for (int x = 0; x < n; x++)
      g_grid[y * n + x] = qrcodegen_getModule(qr, x, y) ? 1 : 0;
  }
  if (style == SSQR_MASK_PYTHON_QRCODE) {
    pyqrcode_blank(g_grid, n);
    return penalty_runs(g_grid, n) + penalty_blocks(g_grid, n)
           + pyqrcode_finder_like(g_grid, n) + pyqrcode_balance(g_grid, n);
  }
  return penalty_runs(g_grid, n) + penalty_blocks(g_grid, n)
         + zxing_finder_like(g_grid, n) + zxing_balance(g_grid, n);
}

/* Encode text (len < 0) or len bytes under one forced mask into qr[]. */
static bool encode_with_mask(const void *data, int len, int mask, uint8_t qr[]) {
  if (len < 0)
    return qrcodegen_encodeText((const char *)data, g_qr_scratch, qr, qrcodegen_Ecc_LOW,
                                qrcodegen_VERSION_MIN, qrcodegen_VERSION_MAX,
                                (enum qrcodegen_Mask)mask, /*boostEcl=*/false);
  memcpy(g_qr_scratch, data, (size_t)len);      /* encodeBinary works in place */
  return qrcodegen_encodeBinary(g_qr_scratch, (size_t)len, qr, qrcodegen_Ecc_LOW,
                                qrcodegen_VERSION_MIN, qrcodegen_VERSION_MAX,
                                (enum qrcodegen_Mask)mask, /*boostEcl=*/false);
}

/* Encode under each mask, keep the one the chosen library would pick, and pack it. */
static int encode_as(const void *data, int len, int style) {
  g_qr_version = 0;
  g_qr_mask = -1;
  if (style != SSQR_MASK_ZXING && style != SSQR_MASK_PYTHON_QRCODE)
    return 0;
  int best_penalty = 0;
  for (int mask = 0; mask < 8; mask++) {
    if (!encode_with_mask(data, len, mask, g_qr_try))
      return 0;
    const int penalty = mask_penalty(g_qr_try, style);
    if (g_qr_mask < 0 || penalty < best_penalty) {
      best_penalty = penalty;
      g_qr_mask = mask;
      memcpy(g_qr, g_qr_try, sizeof(g_qr));
    }
  }
  return ssqr_qr_pack();
}

/* Rasterize `text` to a bare module matrix at Sparrow's ZXing settings, with the mask
 * `style` names (SSQR_MASK_*). Returns the module count per side, or 0 if the text
 * does not fit.
 *
 * boostEcl is FALSE deliberately. ZXing encodes at the level it was asked for;
 * qrcodegen will silently promote L to M/Q/H when the chosen version has room to
 * spare, which produces a perfectly valid QR carrying a different number of data
 * codewords than Sparrow would show. tools/wasm/roundtrip_test.mjs pins this by
 * decoding the result and asserting the EC level comes back L.
 *
 * The caller upper-cases UR/BBQR payloads before getting here, mirroring common/qr.py.
 * It must NOT happen in here, because the same rasterizer also has to handle
 * case-sensitive payloads. */
EMSCRIPTEN_KEEPALIVE
int ssqr_qr_encode(const char *text, int style) {
  if (!text) {
    g_qr_version = 0;
    g_qr_mask = -1;
    return 0;
  }
  return encode_as(text, -1, style);
}

/* The same, for raw bytes in byte mode: a CompactSeedQR, whose payload is the seed's
 * entropy and may hold any byte value, NUL included, so it cannot go through a C
 * string. */
EMSCRIPTEN_KEEPALIVE
int ssqr_qr_encode_bytes(const uint8_t *data, int len, int style) {
  if (!data || len < 0 || (size_t)len > sizeof(g_qr_scratch)) {
    g_qr_version = 0;
    g_qr_mask = -1;
    return 0;
  }
  return encode_as(data, len, style);
}

/* The mask the last encode used, 0-7. */
EMSCRIPTEN_KEEPALIVE
int ssqr_qr_mask(void) { return g_qr_mask; }

/* Pack the symbol just encoded into g_qr_bits; returns its module count. */
static int ssqr_qr_pack(void) {
  const int size = qrcodegen_getSize(g_qr);
  memset(g_qr_bits, 0, (size_t)(size * size + 7) / 8);
  int i = 0;
  for (int y = 0; y < size; y++) {
    for (int x = 0; x < size; x++, i++) {
      if (qrcodegen_getModule(g_qr, x, y))
        g_qr_bits[i >> 3] |= (uint8_t)(1 << (7 - (i & 7)));
    }
  }
  g_qr_version = (size - 17) / 4;
  return size;
}

/* Packed row-major bits, 1 = dark, no quiet zone: the same layout
 * common/qr.py `_pack` produces, so both ends of the verifier speak one format.
 */
EMSCRIPTEN_KEEPALIVE
const uint8_t *ssqr_qr_bits(void) { return g_qr_bits; }

EMSCRIPTEN_KEEPALIVE
int ssqr_qr_version(void) { return g_qr_version; }

/* ---------- QR decode ----------------------------------------------------- */

static k_quirc_t *g_quirc = NULL;
static int g_quirc_w = 0, g_quirc_h = 0;
static k_quirc_result_t g_quirc_result;

/* Hand back the decoder's own grayscale buffer for the caller to fill; returns
 * NULL if the context could not be sized. Resizing reallocates, so it is only
 * done when the dimensions actually change. A camera frame size is stable for
 * the life of a stream, and reallocating per frame would churn the heap at
 * 30 fps. */
EMSCRIPTEN_KEEPALIVE
uint8_t *ssqr_qrd_begin(int w, int h) {
  if (w <= 0 || h <= 0)
    return NULL;
  if (!g_quirc) {
    g_quirc = k_quirc_new();
    if (!g_quirc)
      return NULL;
  }
  if (w != g_quirc_w || h != g_quirc_h) {
    if (k_quirc_resize(g_quirc, w, h) < 0) {
      g_quirc_w = g_quirc_h = 0;
      return NULL;
    }
    g_quirc_w = w;
    g_quirc_h = h;
  }
  return k_quirc_begin(g_quirc, NULL, NULL);
}

/* Process the filled buffer; returns how many codes were located.
 *
 * find_inverted is off for this site's purposes: a SeedSigner shows dark-on-
 * light, and the inverted pass roughly doubles identification cost for frames
 * that will never match. */
EMSCRIPTEN_KEEPALIVE
int ssqr_qrd_end(int find_inverted) {
  if (!g_quirc)
    return 0;
  k_quirc_end(g_quirc, find_inverted != 0);
  return k_quirc_count(g_quirc);
}

/* Decode located code `index`. Returns its payload length, or the negated
 * k_quirc_error_t on failure (so -3 is K_QUIRC_ERROR_FORMAT_ECC). A located
 * code that fails to decode is completely normal: it is what a half-captured
 * frame looks like. */
EMSCRIPTEN_KEEPALIVE
int ssqr_qrd_decode(int index) {
  if (!g_quirc)
    return -1;
  k_quirc_error_t err = k_quirc_decode(g_quirc, index, &g_quirc_result);
  if (err != K_QUIRC_SUCCESS)
    return -(int)err;
  return g_quirc_result.data.payload_len;
}

EMSCRIPTEN_KEEPALIVE
const uint8_t *ssqr_qrd_payload(void) { return g_quirc_result.data.payload; }

/* QR data mode of the last decode (K_QUIRC_DATA_TYPE_ALPHA for Sparrow-style
 * upper-cased UR frames, _BYTE for a CompactSeedQR). */
EMSCRIPTEN_KEEPALIVE
int ssqr_qrd_data_type(void) { return g_quirc_result.data.data_type; }

/* Error-correction level of the last decode (K_QUIRC_ECC_LEVEL_L == 1).
 *
 * Exposed for the round-trip test rather than for the site. It is the direct
 * check on `boostEcl=false` in ssqr_qr_encode: if that ever flips, the symbol
 * stays perfectly valid and perfectly scannable, and the only visible evidence
 * is the EC level reported here coming back as something other than L. */
EMSCRIPTEN_KEEPALIVE
int ssqr_qrd_ecc_level(void) { return g_quirc_result.data.ecc_level; }

EMSCRIPTEN_KEEPALIVE
int ssqr_qrd_qr_version(void) { return g_quirc_result.data.version; }

/* ---------- signature verification (libsecp256k1) ------------------------- */

/* One verify-only context for the life of the page. Creating it builds the small
 * ECMULT_WINDOW_SIZE 4 table; nothing here signs, so no signing context. */
static secp256k1_context *g_secp = NULL;

static const secp256k1_context *secp(void) {
  if (!g_secp)
    g_secp = secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
  return g_secp;
}

/* Results for both verifiers: 1 valid, 0 a well-formed signature that does not
 * verify, negative when an input cannot even be parsed. */
#define SSQR_SIG_BAD_PUBKEY -1
#define SSQR_SIG_BAD_SIGNATURE -2

/* ECDSA over a 32-byte digest, the way embit checks one: the public key in SEC
 * encoding, the signature in DER WITHOUT its trailing sighash byte. No
 * normalization, so a high-S signature fails just as it fails Bitcoin's
 * standardness rules; a SeedSigner always produces low S. */
EMSCRIPTEN_KEEPALIVE
int ssqr_ecdsa_verify(const uint8_t *msg32, const uint8_t *pub, int publen,
                      const uint8_t *der, int derlen) {
  secp256k1_pubkey pubkey;
  secp256k1_ecdsa_signature sig;
  if (!secp256k1_ec_pubkey_parse(secp(), &pubkey, pub, (size_t)publen))
    return SSQR_SIG_BAD_PUBKEY;
  if (!secp256k1_ecdsa_signature_parse_der(secp(), &sig, der, (size_t)derlen))
    return SSQR_SIG_BAD_SIGNATURE;
  return secp256k1_ecdsa_verify(secp(), &sig, msg32, &pubkey);
}

/* BIP340 Schnorr over a 32-byte digest: a 64-byte signature (any sighash byte
 * already removed) against a 32-byte x-only key. For a taproot key-path spend
 * that key is the TWEAKED output key, which is what the scenario data ships. */
EMSCRIPTEN_KEEPALIVE
int ssqr_schnorr_verify(const uint8_t *msg32, const uint8_t *xonly32,
                        const uint8_t *sig64) {
  secp256k1_xonly_pubkey pubkey;
  if (!secp256k1_xonly_pubkey_parse(secp(), &pubkey, xonly32))
    return SSQR_SIG_BAD_PUBKEY;
  return secp256k1_schnorrsig_verify(secp(), sig64, msg32, &pubkey);
}
