/* Prove the browser's runtime QR pipeline produces what the Python build says
 * it should, and that what it produces is readable. It also holds the fresh-key
 * check's in-browser sessions to CPython's (see the end of main()).
 *
 * The site used to ship pre-rendered QR matrices, so there was no second
 * encoder to keep honest. Now the browser generates every animated transaction
 * frame at runtime, and this is the gate that replaces that structural
 * guarantee. For a sample of real transactions it runs the whole loop:
 *
 *     PSBT -> UR fountain -> QR matrix -> image -> QR decode -> UR decode -> PSBT
 *
 * and asserts, at each hop:
 *
 *   parts     identical to the Python reference encoder (case-insensitively;
 *             see below), including deep into the fountain tail. The pure
 *             fragments would match under almost any implementation; the mixed
 *             parts only match if the Xoshiro256 sampler is seeded and stepped
 *             identically, so the tail is where a subtly wrong port shows up.
 *   symbol    same QR version and module count as Python's rasterization, so
 *             mode selection and version fitting cannot drift. Drawn with
 *             python-qrcode's mask choice (the one a SeedSigner's SeedQR has),
 *             each frame must also equal Python's matrix module for module, which
 *             holds that choice to the real library on every size of symbol.
 *   readable  every frame decodes back to its own part, at EC level L and in
 *             alphanumeric mode. That is the real check on `boostEcl=false`
 *             in ssqr.c, and it exercises k_quirc (the same decoder the camera
 *             step uses) on known-good input.
 *   payload   the decoded parts reassemble to the exact PSBT they came from.
 *
 * The mask matters because a scanner can read it: a QR drawn with a mask its
 * supposed source would never pick gives the random-key check away. So the mask
 * section holds both choices the page makes to the real libraries' picks in
 * tools/wasm/qr_masks.json: ZXing's (Sparrow's) for transaction frames and
 * descriptors, python-qrcode's (a SeedSigner's) for SeedQRs. The fresh-key
 * section then requires each test key's SeedQRs to equal python-qrcode's.
 *
 * Run:  python -m tools.wasm.reference && node tools/wasm/roundtrip_test.mjs
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const FIXTURE = process.argv[2] || join(HERE, 'reference.json');

const ssqr = await import(join(ROOT, 'site', 'ssqr.js'));
const { ready, UrPsbtEncoder, UrPsbtDecoder, qrEncode, qrEncodeBytes, qrDecodeGray,
  urRuntimeSpec, UR_OK, QR_MASK_ZXING, QR_MASK_PYTHON_QRCODE } = ssqr;
const { verifySignedPsbt } = await import(join(ROOT, 'site', 'psbt.js'));

/* k_quirc constants (k_quirc.h). */
const ECC_LEVEL_L = 1;
const DATA_TYPE_ALPHA = 2;

/* Render scale and quiet zone for the synthetic decode.
 *
 * This is a pristine bitmap, which per docs/knowledge/qr-scannability-and-
 * verification.md is a STRICTER test than a real camera, not a laxer one: no
 * defocus to average anything away. That is the right trade here: this checks
 * that the encoder emits a correct symbol, not that a phone can read a screen.
 * Scannability is a hardware question and this test does not pretend to answer
 * it. */
const SCALE = 5;
const QUIET = 4;

function b64ToBytes(b64) { return new Uint8Array(Buffer.from(b64, 'base64')); }
function hexToBytes(hex) { return new Uint8Array(Buffer.from(hex, 'hex')); }

/* JSON with object keys sorted at every level. MicroPython's dicts do not keep
   insertion order, so the WASM build and CPython can serialize the same session
   with keys in different orders; only the content has to match. */
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

/* Decode a single QR from a module matrix and return its raw payload bytes (a
   CompactSeedQR is binary, so it cannot come back through a string), or null. */
function decodeRaw(mod, frame) {
  const { img, w } = renderGray(frame);
  const bufPtr = mod._ssqr_qrd_begin(w, w);
  mod.HEAPU8.set(img, bufPtr);
  if (mod._ssqr_qrd_end(0) < 1) return null;
  const len = mod._ssqr_qrd_decode(0);
  if (len <= 0) return null;
  const ptr = mod._ssqr_qrd_payload();
  return mod.HEAPU8.slice(ptr, ptr + len);
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/* The mask fixture's payloads, made exactly as tools/wasm/qr_masks.py makes them:
   bytes from SHA-256 of "<label>/<counter>". */
function maskStream(label, n) {
  const chunks = [];
  for (let counter = 0, len = 0; len < n; counter++) {
    const digest = createHash('sha256').update(`${label}/${counter}`).digest();
    chunks.push(digest);
    len += digest.length;
  }
  return Buffer.concat(chunks).subarray(0, n);
}

/* Text shaped like an upper-cased UR part: a header, then 1 to 1000 letters. */
function urMaskPayload(i) {
  const b = maskStream(`qr-mask ur ${i}`, 1004);
  const length = 1 + (b.readUInt16BE(0) % 1000);
  let letters = '';
  for (let k = 4; k < 4 + length; k++) letters += String.fromCharCode(65 + (b[k] % 26));
  return `UR:CRYPTO-PSBT/${1 + (b[2] % 250)}-${1 + (b[3] % 60)}/${letters}`;
}

/* A SeedQR payload: 12-word standard, 24-word standard, 12-word compact, and 24-word
   compact in turn. Standard is a digit string, compact raw bytes. */
function seedqrMaskPayload(i) {
  const kind = i % 4;
  const words = kind % 2 === 0 ? 12 : 24;
  const b = maskStream(`qr-mask seedqr ${i}`, 2 * words);
  if (kind < 2) {
    let digits = '';
    for (let k = 0; k < words; k++) {
      digits += String(b.readUInt16BE(2 * k) % 2048).padStart(4, '0');
    }
    return digits;
  }
  return new Uint8Array(b.subarray(0, words === 12 ? 16 : 32));
}

/** Blit a bare module matrix into a white-bordered grayscale image. */
function renderGray(frame) {
  const grid = frame.m + QUIET * 2;
  const w = grid * SCALE;
  const img = new Uint8Array(w * w).fill(255);
  for (let r = 0; r < frame.m; r++) {
    for (let c = 0; c < frame.m; c++) {
      const i = r * frame.m + c;
      if (!((frame.bits[i >> 3] >> (7 - (i & 7))) & 1)) continue;
      const y0 = (r + QUIET) * SCALE;
      const x0 = (c + QUIET) * SCALE;
      for (let y = y0; y < y0 + SCALE; y++) img.fill(0, y * w + x0, y * w + x0 + SCALE);
    }
  }
  return { img, w };
}

async function main() {
  const mod = await ready();

  let fixture;
  try {
    fixture = JSON.parse(readFileSync(FIXTURE, 'utf8'));
  } catch (e) {
    console.error(`Could not read ${FIXTURE}: ${e.message}`);
    console.error('Generate it first:  python -m tools.wasm.reference');
    process.exit(2);
  }

  const problems = [];
  let framesChecked = 0;

  for (const c of fixture.cases) {
    const label = `${c.id} ${c.density}`;
    const psbt = b64ToBytes(c.psbt_base64);
    const enc = new UrPsbtEncoder(psbt, c.max_fragment);
    const dec = new UrPsbtDecoder();
    const before = problems.length;

    try {
      if (enc.seqLen !== c.seq_len) {
        problems.push(`${label}: seq_len ${enc.seqLen}, expected ${c.seq_len}`);
      }
      if (enc.isSinglePart !== c.single_part) {
        problems.push(`${label}: single_part ${enc.isSinglePart}, expected ${c.single_part}`);
      }

      for (let i = 0; i < c.parts.length; i++) {
        // Case-insensitive on purpose: cUR upper-cases inside the encoder (the
        // alphanumeric-mode trick), while common/ur2 leaves it to
        // common/qr.py. Same transform, applied one step apart, and UR is
        // case-insensitive on the wire.
        const part = enc.next();
        if (part.toUpperCase() !== c.parts[i].toUpperCase()) {
          problems.push(`${label}: part ${i + 1} differs\n`
            + `        got  ${part.slice(0, 72)}...\n`
            + `        want ${c.parts[i].slice(0, 72)}...`);
          break;                   // the fountain has desynced; the rest is noise
        }

        const frame = qrEncode(part.toUpperCase());
        const want = c.frames[i];
        if (frame.m !== want.m || frame.v !== want.v) {
          problems.push(`${label} frame ${i + 1}: v${frame.v}/${frame.m} modules, `
            + `Python said v${want.v}/${want.m}`);
          continue;
        }
        const asPython = qrEncode(part.toUpperCase(), QR_MASK_PYTHON_QRCODE);
        if (!bytesEqual(asPython.bits, b64ToBytes(want.b))) {
          problems.push(`${label} frame ${i + 1}: drawn with python-qrcode's mask choice `
            + `(mask ${asPython.mask}), it differs from python-qrcode's own matrix`);
        }

        const { img, w } = renderGray(frame);
        const decoded = qrDecodeGray(img, w, w);
        if (decoded.length !== 1) {
          problems.push(`${label} frame ${i + 1}: decoded ${decoded.length} codes, expected 1`);
          continue;
        }
        if (decoded[0] !== part.toUpperCase()) {
          problems.push(`${label} frame ${i + 1}: decoded payload does not match the part`);
          continue;
        }
        const ecc = mod._ssqr_qrd_ecc_level();
        const mode = mod._ssqr_qrd_data_type();
        if (ecc !== ECC_LEVEL_L) {
          problems.push(`${label} frame ${i + 1}: EC level ${ecc}, expected L (${ECC_LEVEL_L}) `
            + `(did boostEcl leak back on?)`);
        }
        if (mode !== DATA_TYPE_ALPHA) {
          problems.push(`${label} frame ${i + 1}: QR mode ${mode}, expected alphanumeric `
            + `(${DATA_TYPE_ALPHA}); was the payload upper-cased?`);
        }

        dec.receive(decoded[0]);
        framesChecked++;
      }

      // The decoder should be done well before the pure set runs out, since the
      // fixture feeds every frame in order.
      if (dec.state !== UR_OK) {
        problems.push(`${label}: UR decoder ended in state ${dec.state}, expected OK `
          + `(${dec.received}/${dec.expected} fragments)`);
      } else if (!bytesEqual(dec.psbt(), psbt)) {
        problems.push(`${label}: reassembled PSBT differs from the source`);
      }
    } finally {
      enc.free();
      dec.free();
    }

    // Far-downstream spot checks: each starts its own encoder at a high sequence
    // number, which also asserts the fountain is a pure function of the sequence
    // number rather than of how many parts have already been pulled.
    for (const far of c.far) {
      const farEnc = new UrPsbtEncoder(psbt, c.max_fragment, far.seq);
      try {
        const part = farEnc.next();
        if (part.toUpperCase() !== far.part.toUpperCase()) {
          problems.push(`${label}: part at seq ${far.seq} differs\n`
            + `        got  ${part.slice(0, 72)}...\n`
            + `        want ${far.part.slice(0, 72)}...`);
          continue;
        }
        const frame = qrEncode(part.toUpperCase());
        if (frame.m !== far.frame.m || frame.v !== far.frame.v) {
          problems.push(`${label} frame at seq ${far.seq}: v${frame.v}/${frame.m} modules, `
            + `Python said v${far.frame.v}/${far.frame.m}`);
          continue;
        }
        const asPython = qrEncode(part.toUpperCase(), QR_MASK_PYTHON_QRCODE);
        if (!bytesEqual(asPython.bits, b64ToBytes(far.frame.b))) {
          problems.push(`${label} frame at seq ${far.seq}: drawn with python-qrcode's mask `
            + `choice (mask ${asPython.mask}), it differs from python-qrcode's own matrix`);
        }
        const { img, w } = renderGray(frame);
        const decoded = qrDecodeGray(img, w, w);
        if (decoded.length !== 1 || decoded[0] !== part.toUpperCase()) {
          problems.push(`${label} frame at seq ${far.seq}: did not decode back to its part`);
          continue;
        }
        framesChecked++;
      } finally {
        farEnc.free();
      }
    }

    const status = problems.length === before ? 'OK' : 'FAIL';
    console.log(`  ${label.padEnd(52)} ${String(c.parts.length + c.far.length).padStart(4)} frames  ${status}`);
  }

  /* --- signature verification (site/psbt.js) ------------------------------
   *
   * The positive cases show the verifier accepts a real signature. The negative
   * ones are the point: a checker that cannot say NO is decoration. Each
   * fixture states what it expects and any deviation is a failure, so
   * "tampered" passing as valid fails just as loudly as "signed" failing.
   */
  console.log();
  let signingChecked = 0;
  for (const c of fixture.signing || []) {
    const before = problems.length;
    let report;
    try {
      report = await verifySignedPsbt(b64ToBytes(c.psbt_base64), c.verify);
    } catch (e) {
      problems.push(`${c.label}: verifier threw: ${e.message}`);
      console.log(`  ${c.label.padEnd(52)} FAIL`);
      continue;
    }

    for (const [field, want] of Object.entries(c.expect)) {
      if (report[field] !== want) {
        problems.push(`${c.label}: ${field} is ${report[field]}, expected ${want}`);
      }
    }
    if (report.txMatches && report.txid !== c.verify.txid) {
      problems.push(`${c.label}: txid ${report.txid}, expected ${c.verify.txid}`);
    }
    for (const seed of c.expect_signers || []) {
      if (!report.signers.some((s) => s.seed === seed)) {
        problems.push(`${c.label}: expected a valid signature from "${seed}", `
          + `got [${report.signers.map((s) => s.seed).join(', ')}]`);
      }
    }
    signingChecked++;
    console.log(`  ${c.label.padEnd(52)} ${problems.length === before ? 'OK' : 'FAIL'}`);
  }

  /* --- UR layout specs (ssqr.urRuntimeSpec) -------------------------------
   *
   * The fresh-key mode computes in the browser what tools/build_site.py ships for
   * every scenario: the fragment count and the module ceiling. Same answer
   * required, on a spread of shipped scenarios from one input to a hundred.
   */
  console.log();
  const DIST = join(ROOT, 'site', 'dist');
  const index = JSON.parse(readFileSync(join(DIST, 'data', 'index.json'), 'utf8'));
  const rt = index.ur_runtime;
  const sample = index.scenarios.filter((sc, i) => !sc.test && (i % 9 === 0
    || sc.num_inputs >= 100));
  let specsChecked = 0;
  for (const sc of sample) {
    const data = JSON.parse(readFileSync(join(DIST, 'data', 'scenario', `${sc.id}.json`)));
    const raw = b64ToBytes(data.psbt_base64);
    for (const [density, shipped] of Object.entries(sc.qr.ur)) {
      const got = urRuntimeSpec(raw, rt.max_fragment[density], rt.min_fragment,
                                rt.layout_ceiling_seq);
      if (canonical(got) !== canonical(shipped)) {
        problems.push(`${sc.id} ${density}: browser UR spec ${canonical(got)} `
          + `differs from the build's ${canonical(shipped)}`);
      }
      specsChecked++;
    }
  }
  console.log(`  ${specsChecked} UR layout specs computed in the browser match the build's`);

  /* --- mask choice (tools/wasm/qr_masks.json) -----------------------------
   *
   * A scanner can read which of the eight masks a QR uses, so the page must pick
   * the one the QR's supposed source would: ZXing's for what Sparrow shows (and on
   * those payloads python-qrcode's as well, a second check of that scorer), and
   * python-qrcode's for a SeedQR a SeedSigner shows. The fixture holds the real
   * libraries' choices; the payloads are remade here as tools/wasm/qr_masks.py made
   * them.
   */
  console.log();
  const maskFixture = JSON.parse(readFileSync(join(HERE, 'qr_masks.json'), 'utf8'));
  let masksChecked = 0;
  const maskMisses = {};
  const checkMask = (what, i, want, got) => {
    masksChecked++;
    if (Number(want) === got) return;
    (maskMisses[what] ||= []).push(`#${i} chose ${got}, ${what} chose ${want}`);
  };
  for (let i = 0; i < maskFixture.ur.count; i++) {
    const text = urMaskPayload(i);
    checkMask(`ZXing ${maskFixture.zxing}`, i, maskFixture.ur.zxing[i],
              qrEncode(text, QR_MASK_ZXING).mask);
    checkMask(`python-qrcode ${maskFixture.python_qrcode}`, i,
              maskFixture.ur.python_qrcode[i], qrEncode(text, QR_MASK_PYTHON_QRCODE).mask);
  }
  for (let i = 0; i < maskFixture.seedqr.count; i++) {
    const payload = seedqrMaskPayload(i);
    const frame = typeof payload === 'string'
      ? qrEncode(payload, QR_MASK_PYTHON_QRCODE)
      : qrEncodeBytes(payload, QR_MASK_PYTHON_QRCODE);
    checkMask(`python-qrcode ${maskFixture.python_qrcode} (SeedQR)`, i,
              maskFixture.seedqr.python_qrcode[i], frame.mask);
  }
  for (const [what, misses] of Object.entries(maskMisses)) {
    problems.push(`${misses.length} mask(s) differ from ${what}: `
      + misses.slice(0, 5).join('; '));
  }
  console.log(`  ${masksChecked} mask choices checked against ZXing ${maskFixture.zxing} `
    + `and python-qrcode ${maskFixture.python_qrcode}`);

  /* --- fresh-key sessions (site/freshkey.js) ------------------------------
   *
   * The fresh-key mode builds its key, PSBT, and verification data in the
   * browser, with embit running in the MicroPython module. Given the same random
   * bytes it must produce exactly the session CPython produced from the same
   * freshkey.py (whose verification data reference.py already held to the
   * build's). Then the device's side has to land where it should: an honest
   * signature verifies and matches the page's reference, a re-nonced one verifies
   * and is flagged. And both SeedQRs must decode back to their payloads at the
   * versions the SeedQR spec fixes, drawn module for module as python-qrcode draws
   * them (a SeedSigner's SeedQR).
   */
  console.log();
  let freshChecked = 0;
  const { newSession } = await import(join(ROOT, 'site', 'freshkey.js'));
  for (const c of fixture.fresh || []) {
    const before = problems.length;
    const session = await newSession({ scriptType: c.script_type, network: c.network,
                                       tipHeight: c.tip_height, options: c.options || {},
                                       rand: hexToBytes(c.rand_hex) });
    if (canonical(session) !== canonical(c.session)) {
      problems.push(`${c.label}: the WASM build's session differs from CPython's`);
    }

    const honest = await verifySignedPsbt(b64ToBytes(c.signed_psbt_base64), session.verify);
    if (!honest.complete || honest.anyInvalid || honest.anyDifferent) {
      problems.push(`${c.label}: honest signature gave complete=${honest.complete} `
        + `anyInvalid=${honest.anyInvalid} anyDifferent=${honest.anyDifferent}`);
    }
    const renonced = await verifySignedPsbt(b64ToBytes(c.renonced_psbt_base64), session.verify);
    if (!renonced.complete || renonced.anyInvalid || !renonced.anyDifferent) {
      problems.push(`${c.label}: re-nonced signature gave complete=${renonced.complete} `
        + `anyInvalid=${renonced.anyInvalid} anyDifferent=${renonced.anyDifferent}`);
    }

    const twelve = session.words === 12;
    const standard = qrEncode(session.standard_digits, QR_MASK_PYTHON_QRCODE);
    const compact = qrEncodeBytes(hexToBytes(session.entropy_hex), QR_MASK_PYTHON_QRCODE);
    if (!bytesEqual(standard.bits, b64ToBytes(c.seedqr_frames.standard))
        || !bytesEqual(compact.bits, b64ToBytes(c.seedqr_frames.compact))) {
      problems.push(`${c.label}: the SeedQRs differ from python-qrcode's (masks `
        + `${standard.mask}/${compact.mask})`);
    }
    const stdBack = decodeRaw(mod, standard);
    const cmpBack = decodeRaw(mod, compact);
    if (!stdBack || Buffer.from(stdBack).toString() !== session.standard_digits) {
      problems.push(`${c.label}: SeedQR does not decode back to its digits`);
    }
    if (!cmpBack || !bytesEqual(cmpBack, hexToBytes(session.entropy_hex))) {
      problems.push(`${c.label}: CompactSeedQR does not decode back to its entropy`);
    }
    if (standard.v !== (twelve ? 2 : 3) || compact.v !== (twelve ? 1 : 2)) {
      problems.push(`${c.label}: SeedQR versions ${standard.v}/${compact.v}, `
        + `expected ${twelve ? '2/1' : '3/2'}`);
    }
    // A multisig wallet's descriptor, drawn the way the page draws it (an upper-cased
    // UR), must decode back to that UR
    if (session.descriptor) {
      const upper = session.descriptor.ur.toUpperCase();
      const back = decodeRaw(mod, qrEncode(upper));
      if (!back || Buffer.from(back).toString() !== upper) {
        problems.push(`${c.label}: the descriptor QR does not decode back to its UR`);
      }
    }
    freshChecked++;
    console.log(`  ${c.label.padEnd(52)} ${problems.length === before ? 'OK' : 'FAIL'}`);
  }

  console.log();
  if (problems.length) {
    for (const p of problems) console.error(`  - ${p}`);
    console.error(`\nFAILED: ${problems.length} problem(s) across ${framesChecked} frames, `
      + `${masksChecked} mask choices, ${signingChecked} signing cases, and `
      + `${freshChecked} random-key sessions`);
    process.exit(1);
  }
  console.log(`PASS: ${framesChecked} frames encoded, rasterized, decoded, and `
    + `reassembled; ${masksChecked} mask choices match the real encoders; `
    + `${signingChecked} signing cases verified; ${freshChecked} random-key `
    + 'sessions identical to CPython');
}

await main();
