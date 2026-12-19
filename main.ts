// Fastest Log Secret Redactor: mask API keys, emails and card numbers in a
// log, in the brief's order, leaving every other byte untouched.
//
// The three patterns name only ASCII characters, and every non-ASCII byte
// is a non-word character for these patterns, so working on the file's
// raw bytes gives exactly the same matches as working on the decoded
// UTF-8 text, while preserving every byte (CR LF line ends, a missing
// final line end, multi-byte characters) as it was. It also skips the
// UTF-8 decode/encode a text pipeline pays for.
//
// Keys and emails are settled by hand on the bytes, with the patterns'
// exact meaning, because both regular expressions are slow here: the
// key expression tries a match at nearly every "s", "p" and "m", and
// the email expression at nearly every letter and digit.
//   - Keys: jump from "_" to "_" with Buffer.indexOf (a native scan),
//     keep the ones a key prefix ends at, and count the run of key
//     characters after it; 12 or more makes a match that runs to the
//     run's end. Candidates come up in the regex's leftmost order, and
//     a candidate whose run is too short is skipped for the next "_",
//     exactly where the regex search would find its next possible match.
//   - Emails: jump from "@" to "@". The local part is the longest run
//     of local-part bytes ending at the "@" (a shorter one would put a
//     local byte where the pattern needs the "@"), never reaching back
//     over the previous match. The domain part is greedy, so the dot
//     before the final letters is the rightmost dot in the domain run
//     that has two or more letters after it, and those letters run as
//     far as they go. A candidate whose domain fails is skipped and
//     the search resumes at the next "@".
//   - Cards keep the brief's own regular expression, which the engine
//     runs faster than a hand scanner on this pattern; it reads the
//     bytes through a latin1 string, one byte per character, so its
//     \b and \d mean exactly what they mean on the decoded text.
//
// The file is plain CommonJS JavaScript in a .ts file: Node 22 runs it
// as it is, with no module-syntax detection pass and no imports beyond
// node:fs, which keeps the start of the run cheap.

const { readdirSync, readFileSync, writeFileSync } = require('node:fs');

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

const name = readdirSync(inDir)[0];
const outName = name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out';

const KEYT = new Uint8Array(256);
const LOCAL = new Uint8Array(256);
const DOMAIN = new Uint8Array(256);
const LETTER = new Uint8Array(256);
for (let c = 65; c <= 90; c++) { KEYT[c] = LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; }
for (let c = 97; c <= 122; c++) { KEYT[c] = LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; }
for (let c = 48; c <= 57; c++) { KEYT[c] = LOCAL[c] = DOMAIN[c] = 1; }
KEYT[95] = KEYT[45] = 1; // _ -
LOCAL[46] = LOCAL[95] = LOCAL[37] = LOCAL[43] = LOCAL[45] = 1; // . _ % + -
DOMAIN[46] = DOMAIN[45] = 1; // . -

const KEY = Buffer.from('[KEY]');
const EMAIL = Buffer.from('[EMAIL]');

let b = readFileSync(inDir + '/' + name);

// (1) API keys: /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g -> [KEY]
{
  const n = b.length;
  let parts = null;
  let last = 0; // output copies b[last..] verbatim up to the next match
  let total = n;
  let pos = 0; // "_" search resumes here
  let at;
  while ((at = b.indexOf(95, pos)) !== -1) {
    // Every key prefix ends in "k", so one byte settles most "_"s.
    let st = -1;
    if (at >= 2 && b[at - 1] === 107) {
      if (b[at - 2] === 115 || b[at - 2] === 112) st = at - 2; // sk_ pk_
      else if (at >= 3 && b[at - 3] === 109 && b[at - 2] === 102) st = at - 3; // mfk_
    }
    if (st === -1) { pos = at + 1; continue; }
    let e = at + 1;
    while (e < n && KEYT[b[e]]) e++;
    if (e - at - 1 >= 12) {
      if (!parts) parts = [];
      parts.push(b.subarray(last, st), KEY);
      total += 5 - (e - st);
      last = e;
      pos = e;
    } else {
      pos = at + 1;
    }
  }
  if (parts) { parts.push(b.subarray(last)); b = Buffer.concat(parts, total); }
}

// (2) Emails: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
{
  const n = b.length;
  let parts = null;
  let last = 0; // output copies b[last..] verbatim up to the next match
  let total = n;
  let cursor = 0; // matches never start before here (end of the last match)
  let pos = 0; // "@" search resumes here
  let at;
  while ((at = b.indexOf(64, pos)) !== -1) {
    // A match needs a domain byte, a dot and two letters after the "@".
    if (at + 4 > n) break;
    let ls = at;
    while (ls > cursor && LOCAL[b[ls - 1]]) ls--;
    if (ls === at) { pos = at + 1; continue; }
    let de = at + 1;
    while (de < n && DOMAIN[b[de]]) de++;
    let q = -1;
    for (let j = de - 1; j >= at + 2; j--) {
      if (b[j] === 46 && j + 2 < n && LETTER[b[j + 1]] && LETTER[b[j + 2]]) { q = j; break; }
    }
    if (q === -1) { pos = at + 1; continue; }
    let te = q + 1;
    while (te < n && LETTER[b[te]]) te++;
    if (!parts) parts = [];
    parts.push(b.subarray(last, ls), EMAIL);
    total += 7 - (te - ls);
    last = te;
    cursor = te;
    pos = te;
  }
  if (parts) { parts.push(b.subarray(last)); b = Buffer.concat(parts, total); }
}

// (3) Cards: /\b(?:\d{4}[- ]?){3}\d{4}\b/g -> [CARD]
const t = b.toString('latin1');
const s = /\d/.test(t) ? t.replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]') : t;

writeFileSync(outDir + '/' + outName, s, 'latin1');
