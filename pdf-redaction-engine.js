/**
 * Cue Office Local PDF Redaction & Metadata Hygiene Engine (v2.1.0)
 * Pure client-side zero-upload static PDF auditor (browser RAM & Node.js 20+).
 *
 * Capabilities:
 *   - Single-pass O(N) lexical stream scanner with direct /Length validation and
 *     streaming-capped FlateDecode decompression (zip-bomb defense, zero network calls)
 *   - Unified stateful CTM (q/Q/cm), fill-color (g/rg/k/cs/sc/scn), and text-matrix
 *     (BT/ET/Tm/Td/TD/TL/T* / ' / ") parser covering literal (...) and hex <...> Tj/TJ
 *     spans underneath dark rectangles, filled polygons, or dark /Redact|/Square annotations
 *   - PDF 1.5+ compressed /ObjStm object stream unpacking for hidden /Info, /Annots, /AcroForm
 *   - Incremental %%EOF save-history detection, /CropBox vs /MediaBox clipped text recovery,
 *     and escaped-literal / UTF-16BE (<FEFF...>) / UTF-16LE (<FFFE...>) / XMP metadata audit
 *   - Fail-closed reporting whenever files are encrypted, use unsupported filters, or hit caps
 *
 * MIT License — Sophon LLC (https://cueoffice.ai/tools/pdf-redaction-checker)
 */
(function (root) {
  "use strict";

  const ENGINE_VERSION = "2.1.0";
  const MAX_PDF_BYTES = 50 * 1024 * 1024; // 50 MiB browser RAM limit
  const MAX_FLATE_STREAMS = 512;
  const MAX_INFLATED_PER_STREAM = 4 * 1024 * 1024; // 4 MiB per-stream zip-bomb cap
  const MAX_TOTAL_INFLATED = 24 * 1024 * 1024; // 24 MiB aggregate decompressed cap
  const MAX_SPANS_TOTAL = 25000;
  const MAX_RECTS_TOTAL = 10000;
  const MAX_GRID_INSERTIONS = 100000;
  const MAX_LARGE_RECTS = 256;
  const MAX_OVERLAP_CHECKS = 200000;

  const INFO_KEYS = [
    "Author",
    "Creator",
    "Producer",
    "Title",
    "Subject",
    "Keywords",
    "CreationDate",
    "ModDate",
  ];

  const NUM_TOKEN_RE = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/;
  const DARK_RESET_CS = new Set([
    "/DeviceGray",
    "/DeviceRGB",
    "/DeviceCMYK",
    "/CalGray",
    "/CalRGB",
    "/G",
    "/RGB",
    "/CMYK",
  ]);

  const UTF16BE_DECODER =
    typeof TextDecoder === "function" ? new TextDecoder("utf-16be", { fatal: false }) : null;
  const UTF16LE_DECODER =
    typeof TextDecoder === "function" ? new TextDecoder("utf-16le", { fatal: false }) : null;
  const UTF8_DECODER =
    typeof TextDecoder === "function" ? new TextDecoder("utf-8", { fatal: false }) : null;

  /* === Zero-dependency ISO 32000-1 §9.10.3 PDF /ToUnicode CMap & /ObjStm Engine === */
  const PdfCMap = (() => {
/**
 * Zero-dependency ISO 32000-1 §9.10.3 PDF `/ToUnicode` CMap, `/ObjStm` object-stream,
 * Font `/Resources` inheritance, and standard `/Encoding` + `/Differences` decoder.
 *
 * Strictly O(N) linear, bounded against CMap bombs & reference cycles, fail-closed on caps,
 * read-only, with zero external runtime dependencies.
 * MIT License — Sophon LLC (https://cueoffice.ai/docs/mcp)
 */

const MAX_INDEXED_OBJS = 8192;
const MAX_OBJ_BODY_CHARS = 65536;
const MAX_OBJSTM_ENTRIES = 2048;
const MAX_CMAP_BYTES = 512 * 1024;
const MAX_CMAPS_PER_PDF = 128;
const MAX_CMAP_MAPPINGS = 16384;
const MAX_BFRANGE_SPAN = 4096;
const MAX_REF_DEPTH = 8;
const MAX_PARENT_HOPS = 16;
const MAX_DECODED_CHARS = 16384;

const UTF16BE_DECODER = new TextDecoder('utf-16be', { fatal: false });

function hexToU8(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}


const BASE14_PASSTHROUGH_FONT = Object.freeze({
  toUnicode: null,
  encoding: null,
  subtype: '',
  isIdentity: false,
  isPassthrough: true,
});

function isPdfWs(ch) {
  return ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\0';
}

function isPdfDelim(ch) {
  return (
    isPdfWs(ch) ||
    ch === '(' || ch === ')' || ch === '<' || ch === '>' ||
    ch === '[' || ch === ']' || ch === '{' || ch === '}' ||
    ch === '/' || ch === '%'
  );
}

function isHexCh(ch) {
  return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

function decodePdfNameToken(raw) {
  if (!raw || !raw.includes('#')) return raw;
  return raw.replace(/#([0-9A-Fa-f]{2})/g, (_, hh) => {
    const code = parseInt(hh, 16);
    if (code >= 0x21 && code <= 0x7e) {
      const ch = String.fromCharCode(code);
      if (!isPdfDelim(ch) && ch !== '#') return ch;
    }
    return `#${hh.toUpperCase()}`;
  });
}

function skipWsAndComments(str, pos, end) {
  let i = pos;
  while (i < end) {
    const ch = str[i];
    if (isPdfWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < end && str[i] !== '\n' && str[i] !== '\r') i += 1;
      continue;
    }
    break;
  }
  return i;
}

function skipLiteralStr(str, start, end, resyncState = null) {
  let i = start + 1;
  let depth = 1;
  const cap = Math.min(end, start + 65536);
  while (i < cap && depth > 0) {
    const ch = str[i];
    if (ch === '\\' && i + 1 < cap) {
      i += 2;
      continue;
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') depth -= 1;
    i += 1;
  }
  if (depth === 0) return i;
  if (resyncState && resyncState.count < 8) {
    resyncState.count += 1;
    return start + 1;
  }
  return cap;
}

function skipHexStr(str, start, end, resyncState = null) {
  let j = start + 1;
  const cap = Math.min(end, start + 65536);
  while (j < cap) {
    const ch = str[j];
    if (isHexCh(ch) || isPdfWs(ch)) j += 1;
    else break;
  }
  if (j < cap && str[j] === '>') return j + 1;
  if (j - start > 32) {
    if (resyncState && resyncState.count < 8) {
      resyncState.count += 1;
      return start + 1;
    }
    return j;
  }
  return start + 1;
}

function skipBalanced(str, start, end, resyncState = null) {
  if (start >= end) return start;
  const ch = str[start];
  if (ch === '<' && start + 1 < end && str[start + 1] === '<') {
    let i = start + 2;
    let depth = 1;
    while (i < end && depth > 0) {
      const c = str[i];
      if (c === '%') {
        i += 1;
        while (i < end && str[i] !== '\n' && str[i] !== '\r') i += 1;
      } else if (c === '(') {
        i = skipLiteralStr(str, i, end, resyncState);
      } else if (c === '<' && i + 1 < end && str[i + 1] === '<') {
        depth += 1;
        i += 2;
      } else if (c === '>' && i + 1 < end && str[i + 1] === '>') {
        depth -= 1;
        i += 2;
      } else if (c === '<') {
        i = skipHexStr(str, i, end, resyncState);
      } else {
        i += 1;
      }
    }
    return i;
  }
  if (ch === '[') {
    let i = start + 1;
    let depth = 1;
    while (i < end && depth > 0) {
      const c = str[i];
      if (c === '%') {
        i += 1;
        while (i < end && str[i] !== '\n' && str[i] !== '\r') i += 1;
      } else if (c === '(') {
        i = skipLiteralStr(str, i, end, resyncState);
      } else if (c === '<' && i + 1 < end && str[i + 1] === '<') {
        i = skipBalanced(str, i, end, resyncState);
      } else if (c === '<') {
        i = skipHexStr(str, i, end, resyncState);
      } else if (c === '[') {
        depth += 1;
        i += 1;
      } else if (c === ']') {
        depth -= 1;
        i += 1;
      } else {
        i += 1;
      }
    }
    return i;
  }
  if (ch === '(') return skipLiteralStr(str, start, end, resyncState);
  if (ch === '<') return skipHexStr(str, start, end, resyncState);
  if (ch === '/') {
    let i = start + 1;
    while (i < end && !isPdfDelim(str[i])) i += 1;
    return i;
  }
  let i = start;
  while (i < end && !isPdfDelim(str[i])) i += 1;
  return i > start ? i : start + 1;
}

/**
 * Parse top-level `/Key value` pairs from a PDF dictionary string `<< ... >>`.
 * Recognizes indirect references (`N G R`), sub-dicts, arrays, names, strings, and scalars.
 */
function parsePdfDictEntries(dictStr) {
  const entries = new Map();
  if (!dictStr || typeof dictStr !== 'string') return entries;
  const open = dictStr.indexOf('<<');
  if (open === -1) return entries;
  const end = skipBalanced(dictStr, open, dictStr.length);
  const innerEnd = end >= open + 4 && dictStr.slice(end - 2, end) === '>>' ? end - 2 : end;
  let i = open + 2;

  while (i < innerEnd) {
    i = skipWsAndComments(dictStr, i, innerEnd);
    if (i >= innerEnd) break;
    if (dictStr[i] !== '/') {
      i = skipBalanced(dictStr, i, innerEnd);
      continue;
    }
    const keyStart = i + 1;
    i += 1;
    while (i < innerEnd && !isPdfDelim(dictStr[i])) i += 1;
    const key = decodePdfNameToken(dictStr.slice(keyStart, i));
    i = skipWsAndComments(dictStr, i, innerEnd);
    if (i >= innerEnd) break;

    const valStart = i;
    const ch = dictStr[i];
    if (ch === '<' && i + 1 < innerEnd && dictStr[i + 1] === '<') {
      i = skipBalanced(dictStr, i, innerEnd);
      entries.set(key, dictStr.slice(valStart, i));
    } else if (ch === '[' || ch === '(' || ch === '<') {
      i = skipBalanced(dictStr, i, innerEnd);
      entries.set(key, dictStr.slice(valStart, i));
    } else if (ch === '/') {
      i = skipBalanced(dictStr, i, innerEnd);
      entries.set(key, '/' + decodePdfNameToken(dictStr.slice(valStart + 1, i)));
    } else {
      const t1End = skipBalanced(dictStr, i, innerEnd);
      const t1 = dictStr.slice(valStart, t1End);
      let nextPos = t1End;
      if (/^\d+$/.test(t1)) {
        const p2 = skipWsAndComments(dictStr, t1End, innerEnd);
        const t2End = skipBalanced(dictStr, p2, innerEnd);
        const t2 = dictStr.slice(p2, t2End);
        if (/^\d+$/.test(t2)) {
          const p3 = skipWsAndComments(dictStr, t2End, innerEnd);
          const t3End = skipBalanced(dictStr, p3, innerEnd);
          const t3 = dictStr.slice(p3, t3End);
          if (t3 === 'R') {
            entries.set(key, `${t1} ${t2} R`);
            i = t3End;
            continue;
          }
        }
      }
      entries.set(key, t1);
      i = nextPos;
    }
  }
  return entries;
}

function parseIndirectRef(val) {
  if (!val || typeof val !== 'string') return null;
  const m = /^\s*(\d+)\s+(\d+)\s+R\s*$/.exec(val);
  return m ? `${m[1]} ${m[2]}` : null;
}

function extractIndirectRefsFromStr(str) {
  const refs = [];
  if (!str) return refs;
  const n = str.length;
  const resync = { count: 0 };
  let i = 0;
  let prev2 = '';
  let prev1 = '';
  while (i < n && refs.length < 256) {
    const ch = str[i];
    if (isPdfWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < n && str[i] !== '\n' && str[i] !== '\r') i += 1;
      continue;
    }
    if (ch === '(') {
      i = skipLiteralStr(str, i, n, resync);
      prev2 = '';
      prev1 = '';
      continue;
    }
    if (ch === '<' && i + 1 < n && str[i + 1] === '<') {
      i += 2;
      prev2 = '';
      prev1 = '';
      continue;
    }
    if (ch === '>' && i + 1 < n && str[i + 1] === '>') {
      i += 2;
      prev2 = '';
      prev1 = '';
      continue;
    }
    if (ch === '<') {
      i = skipHexStr(str, i, n, resync);
      prev2 = '';
      prev1 = '';
      continue;
    }
    if (isPdfDelim(ch)) {
      i += 1;
      prev2 = '';
      prev1 = '';
      continue;
    }
    const start = i;
    while (i < n && !isPdfDelim(str[i])) i += 1;
    const tok = str.slice(start, i);
    if (tok === 'R' && /^\d+$/.test(prev2) && /^\d+$/.test(prev1)) {
      refs.push(`${prev2} ${prev1}`);
      prev2 = '';
      prev1 = '';
    } else {
      prev2 = prev1;
      prev1 = tok;
    }
  }
  return refs;
}

/**
 * Decode UTF-16BE hex string (ISO 32000-1 §9.10.3 destination string in `/ToUnicode` CMap).
 * Rejects lone unpaired surrogates consistently across Node and Python.
 */
function decodeCMapDestHex(hexStr) {
  const clean = hexStr.replace(/[^0-9A-Fa-f]/g, '');
  if (!clean) return '';
  if (clean.length === 2) {
    const code = parseInt(clean, 16);
    return code === 0 ? '' : String.fromCharCode(code);
  }
  const padded = clean.length % 2 === 1 ? clean + '0' : clean;
  const bytes = hexToU8(padded);
  if (bytes.length === 0) return '';
  const evenEnd = bytes.length - (bytes.length % 2);
  if (evenEnd === 0) return '';
  const str = UTF16BE_DECODER.decode(bytes.subarray(0, evenEnd));
  return str.replace(/\x00/g, '');
}

function incrementDestHex(hexStr, delta) {
  const clean = hexStr.replace(/[^0-9A-Fa-f]/g, '');
  if (!clean) return '';
  if (clean.length === 2) {
    const v = parseInt(clean, 16) + delta;
    if (v <= 0 || v > 0xffff) return '';
    return String.fromCharCode(v);
  }
  const padded = clean.length % 2 === 1 ? clean + '0' : clean;
  const bytes = hexToU8(padded);
  if (bytes.length < 2) return '';
  const evenEnd = bytes.length - (bytes.length % 2);
  const lastU16 = (bytes[evenEnd - 2] << 8) | bytes[evenEnd - 1];
  const nextU16 = lastU16 + delta;
  if (nextU16 > 0xffff) return '';
  const copy = new Uint8Array(bytes.subarray(0, evenEnd));
  copy[evenEnd - 2] = (nextU16 >>> 8) & 0xff;
  copy[evenEnd - 1] = nextU16 & 0xff;
  return UTF16BE_DECODER.decode(copy).replace(/\x00/g, '');
}

/**
 * Parse an ISO 32000-1 §9.10.3 `/ToUnicode` CMap stream into a fast, strictly bounded lookup table.
 */
function parseToUnicodeCMap(cmapText) {
  if (!cmapText || typeof cmapText !== 'string') return null;
  const src = cmapText.length > MAX_CMAP_BYTES ? cmapText.slice(0, MAX_CMAP_BYTES) : cmapText;
  if (!src.includes('bfchar') && !src.includes('bfrange') && !src.includes('codespacerange')) {
    return null;
  }

  const tokens = [];
  const n = src.length;
  let i = 0;
  while (i < n && tokens.length < 131072) {
    const ch = src[i];
    if (isPdfWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < n && src[i] !== '\n' && src[i] !== '\r') i += 1;
      continue;
    }
    if ((ch === '<' && i + 1 < n && src[i + 1] === '<') || (ch === '>' && i + 1 < n && src[i + 1] === '>')) {
      i += 2;
      continue;
    }
    if (ch === '<') {
      let j = i + 1;
      let hex = '';
      while (j < n && src[j] !== '>' && hex.length < 128) {
        if (isHexCh(src[j])) hex += src[j];
        else if (!isPdfWs(src[j])) break;
        j += 1;
      }
      if (j < n && src[j] === '>') {
        tokens.push({ t: 'hex', v: hex });
        i = j + 1;
      } else {
        i += 1;
      }
      continue;
    }
    if (ch === '[' || ch === ']') {
      tokens.push({ t: ch, v: ch });
      i += 1;
      continue;
    }
    if (ch === '(') {
      i = skipLiteralStr(src, i, n);
      continue;
    }
    const start = i;
    while (i < n && !isPdfDelim(src[i])) i += 1;
    if (i > start) tokens.push({ t: 'kw', v: src.slice(start, i) });
    else i += 1;
  }

  const codespaces = [];
  const mapByLen = new Map();
  let totalMappings = 0;

  const setMap = (byteLen, code, uni) => {
    if (!uni || totalMappings >= MAX_CMAP_MAPPINGS) return;
    let m = mapByLen.get(byteLen);
    if (!m) {
      m = new Map();
      mapByLen.set(byteLen, m);
    }
    if (!m.has(code)) totalMappings += 1;
    m.set(code, uni);
  };

  let idx = 0;
  while (idx < tokens.length) {
    const tk = tokens[idx];
    if (tk.t === 'kw' && tk.v === 'begincodespacerange') {
      idx += 1;
      while (idx + 1 < tokens.length) {
        if (tokens[idx].t === 'kw' && tokens[idx].v === 'endcodespacerange') {
          idx += 1;
          break;
        }
        if (tokens[idx].t === 'hex' && tokens[idx + 1].t === 'hex') {
          const loHex = tokens[idx].v;
          const hiHex = tokens[idx + 1].v;
          const byteLen = Math.max(1, Math.min(4, Math.ceil(Math.max(loHex.length, hiHex.length) / 2)));
          if (loHex.length <= 8 && hiHex.length <= 8) {
            const low = parseInt(loHex || '0', 16);
            const high = parseInt(hiHex || '0', 16);
            if (Number.isFinite(low) && Number.isFinite(high) && low <= high && codespaces.length < 64) {
              codespaces.push({ len: byteLen, low, high });
            }
          }
          idx += 2;
        } else {
          idx += 1;
        }
      }
      continue;
    }

    if (tk.t === 'kw' && tk.v === 'beginbfchar') {
      idx += 1;
      while (idx + 1 < tokens.length) {
        if (tokens[idx].t === 'kw' && tokens[idx].v === 'endbfchar') {
          idx += 1;
          break;
        }
        if (tokens[idx].t === 'hex' && tokens[idx + 1].t === 'hex') {
          const srcHex = tokens[idx].v;
          const dstHex = tokens[idx + 1].v;
          if (srcHex.length > 0 && srcHex.length <= 8) {
            const byteLen = Math.max(1, Math.min(4, Math.ceil(srcHex.length / 2)));
            const code = parseInt(srcHex, 16);
            const uni = decodeCMapDestHex(dstHex);
            if (Number.isFinite(code) && uni) setMap(byteLen, code, uni);
          }
          idx += 2;
        } else {
          idx += 1;
        }
      }
      continue;
    }

    if (tk.t === 'kw' && tk.v === 'beginbfrange') {
      idx += 1;
      while (idx + 2 < tokens.length) {
        if (tokens[idx].t === 'kw' && tokens[idx].v === 'endbfrange') {
          idx += 1;
          break;
        }
        if (tokens[idx].t === 'hex' && tokens[idx + 1].t === 'hex') {
          const sHex = tokens[idx].v;
          const eHex = tokens[idx + 1].v;
          const byteLen = Math.max(1, Math.min(4, Math.ceil(Math.max(sHex.length, eHex.length) / 2)));
          const sCode = sHex.length > 0 && sHex.length <= 8 ? parseInt(sHex, 16) : -1;
          const eCode = eHex.length > 0 && eHex.length <= 8 ? parseInt(eHex, 16) : -1;
          idx += 2;
          if (idx < tokens.length && tokens[idx].t === 'hex') {
            const dstHex = tokens[idx].v;
            idx += 1;
            if (sCode >= 0 && eCode >= sCode) {
              const span = Math.min(eCode - sCode + 1, MAX_BFRANGE_SPAN);
              for (let k = 0; k < span && totalMappings < MAX_CMAP_MAPPINGS; k += 1) {
                const uni = incrementDestHex(dstHex, k);
                if (uni) setMap(byteLen, sCode + k, uni);
              }
            }
          } else if (idx < tokens.length && tokens[idx].t === '[') {
            idx += 1;
            let k = 0;
            while (idx < tokens.length && tokens[idx].t !== ']') {
              if (tokens[idx].t === 'hex' && sCode >= 0 && eCode >= sCode && k < MAX_BFRANGE_SPAN) {
                if (sCode + k <= eCode) {
                  const uni = decodeCMapDestHex(tokens[idx].v);
                  if (uni) setMap(byteLen, sCode + k, uni);
                }
                k += 1;
              }
              idx += 1;
            }
            if (idx < tokens.length && tokens[idx].t === ']') idx += 1;
          }
        } else {
          idx += 1;
        }
      }
      continue;
    }

    idx += 1;
  }

  if (totalMappings === 0) return null;

  const lengthSet = new Set();
  for (const cs of codespaces) lengthSet.add(cs.len);
  for (const l of mapByLen.keys()) lengthSet.add(l);
  const lengths = Array.from(lengthSet).sort((a, b) => a - b);

  return { codespaces, mapByLen, lengths, totalMappings };
}

/**
 * Decode a raw byte sequence using a parsed `/ToUnicode` CMap with ISO 32000-1 §9.10.2 fallback
 * to `fallbackEncoding` (or standard ASCII for 1-byte non-Identity simple fonts) on unmapped codes.
 */
function decodeCMapBytes(bytes, cmap, fallbackEncoding = null, allowAsciiSingleByteFallback = false) {
  if (!bytes || bytes.length === 0 || !cmap) return { text: '', matched: 0, fallbackCount: 0, total: 0 };
  const { codespaces, mapByLen, lengths } = cmap;
  const hasCodespaces = codespaces.length > 0;
  const out = [];
  let charLen = 0;
  let i = 0;
  let matched = 0;
  let fallbackCount = 0;
  let total = 0;
  const n = bytes.length;

  const appendOut = (s) => {
    if (!s || charLen >= MAX_DECODED_CHARS) return;
    const rem = MAX_DECODED_CHARS - charLen;
    const piece = s.length <= rem ? s : s.slice(0, rem);
    out.push(piece);
    charLen += piece.length;
  };

  while (i < n && charLen < MAX_DECODED_CHARS) {
    let consumed = 0;
    for (let li = 0; li < lengths.length; li += 1) {
      const len = lengths[li];
      if (allowAsciiSingleByteFallback && len > 1) continue;
      if (i + len > n) continue;
      let code = 0;
      for (let b = 0; b < len; b += 1) {
        code = (code * 256) + bytes[i + b];
      }
      const m = mapByLen.get(len);
      if (m && m.has(code)) {
        appendOut(m.get(code));
        matched += 1;
        total += 1;
        consumed = len;
        break;
      }
      if (hasCodespaces) {
        let inSpace = false;
        for (let ci = 0; ci < codespaces.length; ci += 1) {
          const cs = codespaces[ci];
          if (cs.len === len && code >= cs.low && code <= cs.high) {
            inSpace = true;
            break;
          }
        }
        if (inSpace) {
          total += 1;
          consumed = len;
          if (len === 1) {
            if (fallbackEncoding && fallbackEncoding[code]) {
              appendOut(fallbackEncoding[code]);
              fallbackCount += 1;
            } else if (allowAsciiSingleByteFallback && ((code >= 0x20 && code <= 0x7e) || code === 0x09 || code === 0x0a)) {
              appendOut(String.fromCharCode(code));
              fallbackCount += 1;
            }
          }
          break;
        }
      }
    }
    if (consumed > 0) {
      i += consumed;
    } else {
      const b0 = bytes[i];
      if (fallbackEncoding && fallbackEncoding[b0]) {
        appendOut(fallbackEncoding[b0]);
        fallbackCount += 1;
      } else if (allowAsciiSingleByteFallback && ((b0 >= 0x20 && b0 <= 0x7e) || b0 === 0x09 || b0 === 0x0a)) {
        appendOut(String.fromCharCode(b0));
        fallbackCount += 1;
      }
      total += 1;
      i += 1;
    }
  }
  return { text: out.join(''), matched, fallbackCount, total };
}

// --- Standard PDF Single-Byte Encodings (ISO 32000-1 Annex D) ---

const WIN_ANSI_80_9F = [
  0x20ac, 0x0081, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021,
  0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008d, 0x017d, 0x008f,
  0x0090, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
  0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0x009d, 0x017e, 0x0178,
];

const PDF_DOC_80_9F = [
  0x2022, 0x2020, 0x2021, 0x2026, 0x2014, 0x2013, 0x0192, 0x2044,
  0x2039, 0x203a, 0x2212, 0x2030, 0x201e, 0x201c, 0x201d, 0x2018,
  0x2019, 0x201a, 0x2122, 0xfb01, 0xfb02, 0x0141, 0x0152, 0x0160,
  0x0178, 0x017d, 0x0131, 0x0142, 0x0153, 0x0161, 0x017e, 0x0000,
];

const MAC_ROMAN_80_FF = [
  0x00c4, 0x00c5, 0x00c7, 0x00c9, 0x00d1, 0x00d6, 0x00dc, 0x00e1,
  0x00e0, 0x00e2, 0x00e4, 0x00e3, 0x00e5, 0x00e7, 0x00e9, 0x00e8,
  0x00ea, 0x00eb, 0x00ed, 0x00ec, 0x00ee, 0x00ef, 0x00f1, 0x00f3,
  0x00f2, 0x00f4, 0x00f6, 0x00f5, 0x00fa, 0x00f9, 0x00fb, 0x00fc,
  0x2020, 0x00b0, 0x00a2, 0x00a3, 0x00a7, 0x2022, 0x00b6, 0x00df,
  0x00ae, 0x00a9, 0x2122, 0x00b4, 0x00a8, 0x2260, 0x00c6, 0x00d8,
  0x221e, 0x00b1, 0x2264, 0x2265, 0x00a5, 0x00b5, 0x2202, 0x2211,
  0x220f, 0x03c0, 0x222b, 0x00aa, 0x00ba, 0x03a9, 0x00e6, 0x00f8,
  0x00bf, 0x00a1, 0x00ac, 0x221a, 0x0192, 0x2248, 0x2206, 0x00ab,
  0x00bb, 0x2026, 0x00a0, 0x00c0, 0x00c3, 0x00d5, 0x0152, 0x0153,
  0x2013, 0x2014, 0x201c, 0x201d, 0x2018, 0x2019, 0x00f7, 0x25ca,
  0x00ff, 0x0178, 0x2044, 0x20ac, 0x2039, 0x203a, 0xfb01, 0xfb02,
  0x2021, 0x00b7, 0x201a, 0x201e, 0x2030, 0x00c2, 0x00ca, 0x00c1,
  0x00cb, 0x00c8, 0x00cd, 0x00ce, 0x00cf, 0x00cc, 0x00d3, 0x00d4,
  0xf8ff, 0x00d2, 0x00da, 0x00db, 0x00d9, 0x0131, 0x02c6, 0x02dc,
  0x00af, 0x02d8, 0x02d9, 0x02da, 0x00b8, 0x02dd, 0x02db, 0x02c7,
];

const AGL_GLYPHS = Object.freeze({
  space: ' ', exclam: '!', quotedbl: '"', numbersign: '#', dollar: '$',
  percent: '%', ampersand: '&', quotesingle: "'", parenleft: '(', parenright: ')',
  asterisk: '*', plus: '+', comma: ',', hyphen: '-', minus: '-', period: '.',
  slash: '/', zero: '0', one: '1', two: '2', three: '3', four: '4', five: '5',
  six: '6', seven: '7', eight: '8', nine: '9', colon: ':', semicolon: ';',
  less: '<', equal: '=', greater: '>', question: '?', at: '@',
  bracketleft: '[', backslash: '\\', bracketright: ']', asciicircum: '^',
  underscore: '_', grave: '`', braceleft: '{', bar: '|', braceright: '}',
  asciitilde: '~', Euro: '\u20ac', sterling: '\u00a3', yen: '\u00a5', cent: '\u00a2',
  section: '\u00a7', paragraph: '\u00b6', copyright: '\u00a9', registered: '\u00ae',
  trademark: '\u2122', degree: '\u00b0', plusminus: '\u00b1', multiply: '\u00d7',
  divide: '\u00f7', endash: '\u2013', emdash: '\u2014', bullet: '\u2022',
  ellipsis: '\u2026', quoteleft: '\u2018', quoteright: '\u2019',
  quotedblleft: '\u201c', quotedblright: '\u201d', quotesinglbase: '\u201a',
  quotedblbase: '\u201e', guilsinglleft: '\u2039', guilsinglright: '\u203a',
  guillemotleft: '\u00ab', guillemotright: '\u00bb', dagger: '\u2020',
  daggerdbl: '\u2021', perthousand: '\u2030', fi: 'fi', fl: 'fl', ff: 'ff',
  ffi: 'ffi', ffl: 'ffl', nbspace: ' ', nonbreakingspace: ' ',
});

function buildBaseEncodingTable(baseName) {
  const table = new Array(256);
  for (let b = 0; b < 256; b += 1) {
    if (b >= 0x20 && b <= 0x7e) table[b] = String.fromCharCode(b);
    else if (b === 0x09 || b === 0x0a) table[b] = String.fromCharCode(b);
    else table[b] = '';
  }
  if (baseName === '/WinAnsiEncoding') {
    for (let b = 0x80; b <= 0x9f; b += 1) {
      const cp = WIN_ANSI_80_9F[b - 0x80];
      if (cp >= 0x20 && !(cp >= 0x80 && cp <= 0x9f)) table[b] = String.fromCharCode(cp);
    }
    for (let b = 0xa0; b <= 0xff; b += 1) table[b] = String.fromCharCode(b);
  } else if (baseName === '/PDFDocEncoding') {
    for (let b = 0x80; b <= 0x9f; b += 1) {
      const cp = PDF_DOC_80_9F[b - 0x80];
      if (cp >= 0x20) table[b] = String.fromCharCode(cp);
    }
    for (let b = 0xa1; b <= 0xff; b += 1) table[b] = String.fromCharCode(b);
    table[0xa0] = '\u20ac';
  } else if (baseName === '/MacRomanEncoding') {
    for (let b = 0x80; b <= 0xff; b += 1) {
      table[b] = String.fromCharCode(MAC_ROMAN_80_FF[b - 0x80]);
    }
  }
  return table;
}

/**
 * Decode Adobe Glyph List, `uniXXXX[YYYY]` (strictly validating UTF-16 surrogate pairs
 * identically between Node and Python), and `uXXXXX` glyph names.
 */
function glyphNameToUnicode(glyphName) {
  if (!glyphName) return '';
  const name = glyphName.startsWith('/') ? glyphName.slice(1) : glyphName;
  if (!name || name === '.notdef') return '';
  if (name.length === 1) return name;
  if (Object.prototype.hasOwnProperty.call(AGL_GLYPHS, name)) return AGL_GLYPHS[name];
  if (name.startsWith('uni') && name.length >= 7 && (name.length - 3) % 4 === 0 && /^[0-9A-Fa-f]+$/.test(name.slice(3))) {
    const units = [];
    for (let k = 3; k < name.length; k += 4) {
      units.push(parseInt(name.slice(k, k + 4), 16));
    }
    let out = '';
    for (let idx = 0; idx < units.length; idx += 1) {
      const u = units[idx];
      if (u >= 0xd800 && u <= 0xdbff) {
        if (idx + 1 < units.length && units[idx + 1] >= 0xdc00 && units[idx + 1] <= 0xdfff) {
          const cp = 0x10000 + (((u - 0xd800) << 10) | (units[idx + 1] - 0xdc00));
          out += String.fromCodePoint(cp);
          idx += 1;
        }
        // Reject lone high surrogate identically in Node & Python
      } else if (u >= 0xdc00 && u <= 0xdfff) {
        // Reject lone low surrogate identically in Node & Python
      } else if (u >= 0x20) {
        out += String.fromCharCode(u);
      }
    }
    return out;
  }
  const um = /^u([0-9A-Fa-f]{4,6})$/.exec(name);
  if (um) {
    const cp = parseInt(um[1], 16);
    if (cp >= 0x20 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
      return String.fromCodePoint(cp);
    }
  }
  return '';
}

function parseEncodingSpec(encVal, resolveObj) {
  if (!encVal) return null;
  if (
    encVal === '/WinAnsiEncoding' ||
    encVal === '/MacRomanEncoding' ||
    encVal === '/PDFDocEncoding' ||
    encVal === '/StandardEncoding'
  ) {
    return buildBaseEncodingTable(encVal);
  }
  if (encVal === '/Identity-H' || encVal === '/Identity-V') return null;

  const dictStr = encVal.startsWith('<<') ? encVal : resolveObj(encVal);
  if (!dictStr || !dictStr.includes('<<')) return null;
  const d = parsePdfDictEntries(dictStr);
  const baseName = d.get('BaseEncoding') || '/WinAnsiEncoding';
  const diffStr = d.get('Differences');
  if (!diffStr && !d.get('BaseEncoding')) return null;

  const table = buildBaseEncodingTable(baseName);
  if (diffStr && diffStr.startsWith('[')) {
    const inner = diffStr.slice(1, diffStr.endsWith(']') ? -1 : diffStr.length);
    let i = 0;
    const n = inner.length;
    let code = 0;
    let count = 0;
    while (i < n && count < 512) {
      i = skipWsAndComments(inner, i, n);
      if (i >= n) break;
      if (inner[i] === '/') {
        const s = i + 1;
        i += 1;
        while (i < n && !isPdfDelim(inner[i])) i += 1;
        const gName = decodePdfNameToken(inner.slice(s, i));
        if (code >= 0 && code <= 255) {
          const uni = glyphNameToUnicode(gName);
          if (uni) table[code] = uni;
        }
        code += 1;
        count += 1;
      } else {
        const s = i;
        while (i < n && !isPdfDelim(inner[i])) i += 1;
        const tok = inner.slice(s, i);
        if (/^\d+$/.test(tok)) {
          code = parseInt(tok, 10);
        } else if (i === s) {
          i += 1;
        }
      }
    }
  }
  return table;
}

/**
 * Index top-level `N G obj ... endobj` objects from `nonStreamLatin1` (supporting `%comment`
 * delimiters between tokens per ISO 32000-1) and unpack PDF 1.5+ `/Type /ObjStm` compressed
 * object streams (with comment-safe header parsing and non-monotonic offset sorting).
 */
function indexPdfObjects(nonStreamLatin1, streamEntries, capState = { hitCap: false }) {
  const objMap = new Map();
  const resyncState = { count: 0 };
  const n = nonStreamLatin1.length;
  let i = 0;

  while (i < n) {
    const ch = nonStreamLatin1[i];
    if (isPdfWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < n && nonStreamLatin1[i] !== '\n' && nonStreamLatin1[i] !== '\r') i += 1;
      continue;
    }
    if (ch === '(') {
      i = skipLiteralStr(nonStreamLatin1, i, n, resyncState);
      continue;
    }
    if (ch === '<' && i + 1 < n && nonStreamLatin1[i + 1] === '<') {
      i = skipBalanced(nonStreamLatin1, i, n, resyncState);
      continue;
    }
    if (ch === '<') {
      i = skipHexStr(nonStreamLatin1, i, n, resyncState);
      continue;
    }
    if (ch >= '0' && ch <= '9') {
      const nStart = i;
      while (i < n && nonStreamLatin1[i] >= '0' && nonStreamLatin1[i] <= '9') i += 1;
      if (i < n && (isPdfWs(nonStreamLatin1[i]) || nonStreamLatin1[i] === '%')) {
        const objNum = nonStreamLatin1.slice(nStart, i);
        const gStart = skipWsAndComments(nonStreamLatin1, i, n);
        let gEnd = gStart;
        while (gEnd < n && nonStreamLatin1[gEnd] >= '0' && nonStreamLatin1[gEnd] <= '9') gEnd += 1;
        if (gEnd > gStart && gEnd < n && (isPdfWs(nonStreamLatin1[gEnd]) || nonStreamLatin1[gEnd] === '%')) {
          const genNum = nonStreamLatin1.slice(gStart, gEnd);
          const kwStart = skipWsAndComments(nonStreamLatin1, gEnd, n);
          if (
            nonStreamLatin1.startsWith('obj', kwStart) &&
            (kwStart + 3 >= n || isPdfDelim(nonStreamLatin1[kwStart + 3]))
          ) {
            if (objMap.size >= MAX_INDEXED_OBJS) {
              capState.hitCap = true;
              break;
            }
            const bodyStart = skipWsAndComments(nonStreamLatin1, kwStart + 3, n);
            let p = bodyStart;
            const scanCap = Math.min(n, bodyStart + MAX_OBJ_BODY_CHARS);
            let bodyEnd = scanCap;
            let foundEndObj = false;
            while (p < scanCap) {
              const pc = nonStreamLatin1[p];
              if (pc === '%') {
                p += 1;
                while (p < scanCap && nonStreamLatin1[p] !== '\n' && nonStreamLatin1[p] !== '\r') p += 1;
                continue;
              }
              if (pc === '(') {
                p = skipLiteralStr(nonStreamLatin1, p, scanCap, resyncState);
                continue;
              }
              if (pc === '<' && p + 1 < scanCap && nonStreamLatin1[p + 1] === '<') {
                p = skipBalanced(nonStreamLatin1, p, scanCap, resyncState);
                continue;
              }
              if (pc === '<') {
                p = skipHexStr(nonStreamLatin1, p, scanCap, resyncState);
                continue;
              }
              if (
                nonStreamLatin1.startsWith('endobj', p) &&
                (p === bodyStart || isPdfDelim(nonStreamLatin1[p - 1])) &&
                (p + 6 >= n || isPdfDelim(nonStreamLatin1[p + 6]))
              ) {
                bodyEnd = p;
                foundEndObj = true;
                break;
              }
              p += 1;
            }
            if (!foundEndObj && scanCap < n) {
              capState.hitCap = true;
            }
            objMap.set(`${objNum} ${genNum}`, nonStreamLatin1.slice(bodyStart, bodyEnd).trim());
            i = foundEndObj ? bodyEnd + 6 : bodyEnd;
            continue;
          }
        }
      }
      continue;
    }
    i += 1;
  }

  // Unpack PDF 1.5+ /Type /ObjStm compressed object streams (dict-parsed, comment-safe & sorted offsets)
  if (Array.isArray(streamEntries)) {
    for (const se of streamEntries) {
      if (!se || !se.dict || !se.content) continue;
      if (!se.dict.includes('ObjStm') && !se.dict.includes('#')) continue;
      const d = parsePdfDictEntries(se.dict);
      if (d.get('Type') !== '/ObjStm') continue;
      const count = Number(d.get('N'));
      const first = Number(d.get('First'));
      if (
        !Number.isSafeInteger(count) || count <= 0 || count > MAX_OBJSTM_ENTRIES ||
        !Number.isSafeInteger(first) || first <= 0 || first > se.content.length
      ) {
        if (Number.isSafeInteger(count) && count > MAX_OBJSTM_ENTRIES) capState.hitCap = true;
        continue;
      }
      // Extract integer pairs from header [0, first) skipping %comments cleanly
      const hdrNums = [];
      let hi = 0;
      while (hi < first && hdrNums.length < count * 2) {
        hi = skipWsAndComments(se.content, hi, first);
        if (hi >= first) break;
        const hs = hi;
        while (hi < first && se.content[hi] >= '0' && se.content[hi] <= '9') hi += 1;
        if (hi > hs) {
          hdrNums.push(se.content.slice(hs, hi));
        } else {
          hi += 1;
        }
      }
      const pairs = [];
      for (let p = 0; p + 1 < hdrNums.length && pairs.length < count; p += 2) {
        pairs.push({ objNum: hdrNums[p], off: Number(hdrNums[p + 1]) });
      }
      // Sort offsets to derive accurate end boundaries even when ObjStm offsets are non-monotonic
      const sortedOffs = Array.from(new Set(pairs.map((x) => x.off))).sort((a, b) => a - b);
      const nextOffMap = new Map();
      for (let oi = 0; oi < sortedOffs.length; oi += 1) {
        nextOffMap.set(sortedOffs[oi], oi + 1 < sortedOffs.length ? first + sortedOffs[oi + 1] : se.content.length);
      }
      for (let k = 0; k < pairs.length; k += 1) {
        if (objMap.size >= MAX_INDEXED_OBJS) {
          capState.hitCap = true;
          break;
        }
        const startOff = first + pairs[k].off;
        const endOff = nextOffMap.get(pairs[k].off) ?? se.content.length;
        if (startOff >= first && endOff >= startOff && endOff <= se.content.length) {
          const body = se.content.slice(startOff, Math.min(endOff, startOff + MAX_OBJ_BODY_CHARS)).trim();
          if (body) objMap.set(`${pairs[k].objNum} 0`, body);
        }
      }
    }
  }

  return objMap;
}

/**
 * Build a per-document PDF font & `/ToUnicode` CMap context from already-scanned stream info.
 * Zero extra zlib inflation — reuses `streamEntries` & `streamByObj` from `inspectPdfStreams`.
 */
function buildPdfFontContext(nonStreamLatin1, streamEntries, streamByObj) {
  const empty = {
    hasCMapFonts: false,
    cmapFontsCount: 0,
    encodedFontsCount: 0,
    hitCap: false,
    globalFonts: new Map(),
    streamFontsByObjKey: new Map(),
    contentStreamObjKeys: new Set(),
  };
  if (!nonStreamLatin1) return empty;

  const capState = { hitCap: false };
  const objMap = indexPdfObjects(nonStreamLatin1, streamEntries, capState);

  const resolveObj = (val, depth = 0, seen = null) => {
    if (!val || depth > MAX_REF_DEPTH) return null;
    const ref = parseIndirectRef(val);
    if (!ref) return val;
    const visited = seen || new Set();
    if (visited.has(ref)) return null;
    visited.add(ref);
    const body = objMap.get(ref);
    if (!body) return null;
    const nested = parseIndirectRef(body);
    return nested ? resolveObj(body, depth + 1, visited) : body;
  };

  const fontCache = new Map();
  let parsedCMapsCount = 0;
  let cmapFontsCount = 0;
  let encodedFontsCount = 0;

  const parseFontDict = (fontVal, cacheKey = null) => {
    const ref = parseIndirectRef(fontVal);
    const key = cacheKey || ref;
    if (key && fontCache.has(key)) return fontCache.get(key);
    const body = ref ? objMap.get(ref) : fontVal;
    if (!body || !body.includes('<<')) {
      if (key) fontCache.set(key, BASE14_PASSTHROUGH_FONT);
      return BASE14_PASSTHROUGH_FONT;
    }
    const d = parsePdfDictEntries(body);
    let toUnicode = null;
    const tuVal = d.get('ToUnicode');
    if (tuVal) {
      const tuRef = parseIndirectRef(tuVal);
      if (tuRef && streamByObj && streamByObj.has(tuRef)) {
        if (parsedCMapsCount >= MAX_CMAPS_PER_PDF) {
          capState.hitCap = true;
        } else {
          const st = streamByObj.get(tuRef);
          if (st && st.content) {
            toUnicode = parseToUnicodeCMap(st.content);
            if (toUnicode) parsedCMapsCount += 1;
          }
        }
      }
    }
    const encVal = d.get('Encoding');
    const encoding = parseEncodingSpec(encVal, resolveObj);
    const subtype = d.get('Subtype') || '';
    const isIdentity = encVal === '/Identity-H' || encVal === '/Identity-V' || subtype === '/Type0';
    if (!toUnicode && !encoding) {
      if (key) fontCache.set(key, BASE14_PASSTHROUGH_FONT);
      return BASE14_PASSTHROUGH_FONT;
    }
    const decoder = {
      toUnicode,
      encoding,
      subtype,
      isIdentity,
      isPassthrough: false,
    };
    if (toUnicode) cmapFontsCount += 1;
    else if (encoding) encodedFontsCount += 1;
    if (key) fontCache.set(key, decoder);
    return decoder;
  };

  const extractFontsFromResources = (resVal) => {
    const fonts = new Map();
    if (!resVal) return fonts;
    const resBody = resolveObj(resVal);
    if (!resBody || !resBody.includes('<<')) return fonts;
    const resDict = parsePdfDictEntries(resBody);
    const fontVal = resDict.get('Font');
    if (!fontVal) return fonts;
    const fontBody = resolveObj(fontVal);
    if (!fontBody || !fontBody.includes('<<')) return fonts;
    const fontDict = parsePdfDictEntries(fontBody);
    for (const [fName, fRef] of fontDict.entries()) {
      fonts.set('/' + fName, parseFontDict(fRef));
    }
    return fonts;
  };

  const resolvePageFonts = (pageDict) => {
    const merged = new Map();
    const chain = [];
    let curDict = pageDict;
    const seenParents = new Set();
    for (let hop = 0; hop < MAX_PARENT_HOPS && curDict; hop += 1) {
      chain.push(curDict);
      const parentVal = curDict.get('Parent');
      const pRef = parseIndirectRef(parentVal);
      if (!pRef || seenParents.has(pRef)) break;
      seenParents.add(pRef);
      const pBody = objMap.get(pRef);
      if (!pBody || !pBody.includes('<<')) break;
      curDict = parsePdfDictEntries(pBody);
    }
    for (let k = chain.length - 1; k >= 0; k -= 1) {
      const resVal = chain[k].get('Resources');
      if (resVal) {
        const fMap = extractFontsFromResources(resVal);
        // Child page /Font overrides ancestor /Parent (including Base-14 passthrough resetting a CMap!)
        for (const [fk, fv] of fMap.entries()) merged.set(fk, fv);
      }
    }
    return merged;
  };

  const globalFonts = new Map();
  const streamFontsByObjKey = new Map();
  const contentStreamObjKeys = new Set();

  for (const [objKey, body] of objMap.entries()) {
    if (!body || !body.includes('<<')) continue;
    const d = parsePdfDictEntries(body);
    const type = d.get('Type') || '';
    const subtype = d.get('Subtype') || '';

    if (type === '/Page' || d.has('Contents')) {
      const pageFonts = resolvePageFonts(d);
      for (const [fk, fv] of pageFonts.entries()) {
        if (!fv.isPassthrough && !globalFonts.has(fk)) globalFonts.set(fk, fv);
      }
      const contentsVal = d.get('Contents');
      if (contentsVal) {
        const singleRef = parseIndirectRef(contentsVal);
        if (singleRef) {
          contentStreamObjKeys.add(singleRef);
          if (pageFonts.size > 0) streamFontsByObjKey.set(singleRef, pageFonts);
        } else {
          const resolvedContents = resolveObj(contentsVal) || contentsVal;
          const refs = extractIndirectRefsFromStr(resolvedContents);
          for (const r of refs) {
            contentStreamObjKeys.add(r);
            if (pageFonts.size > 0) streamFontsByObjKey.set(r, pageFonts);
          }
        }
      }
    } else if (subtype === '/Form') {
      contentStreamObjKeys.add(objKey);
      const resVal = d.get('Resources');
      if (resVal) {
        const formFonts = extractFontsFromResources(resVal);
        if (formFonts.size > 0) {
          streamFontsByObjKey.set(objKey, formFonts);
          for (const [fk, fv] of formFonts.entries()) {
            if (!fv.isPassthrough && !globalFonts.has(fk)) globalFonts.set(fk, fv);
          }
        }
      }
    } else if (d.has('AP')) {
      const apVal = resolveObj(d.get('AP')) || d.get('AP');
      const hop1 = extractIndirectRefsFromStr(apVal);
      for (const r of hop1) {
        contentStreamObjKeys.add(r);
        const sub = objMap.get(r);
        if (sub && sub.includes('<<')) {
          for (const r2 of extractIndirectRefsFromStr(sub)) {
            contentStreamObjKeys.add(r2);
          }
        }
      }
    } else if (d.has('Font')) {
      const fMap = extractFontsFromResources(body);
      for (const [fk, fv] of fMap.entries()) {
        if (!fv.isPassthrough && !globalFonts.has(fk)) globalFonts.set(fk, fv);
      }
    }
  }

  return {
    hasCMapFonts: cmapFontsCount > 0,
    cmapFontsCount,
    encodedFontsCount,
    hitCap: capState.hitCap,
    globalFonts,
    streamFontsByObjKey,
    contentStreamObjKeys,
  };
}

function hasBomOrUnicodeTagBytes(bytes) {
  if (!bytes || bytes.length < 2) return false;
  if ((bytes[0] === 0xfe && bytes[1] === 0xff) || (bytes[0] === 0xff && bytes[1] === 0xfe)) return true;
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return true;
  for (let i = 0; i + 3 < bytes.length; i += 2) {
    if (bytes[i] === 0xdb && bytes[i + 1] === 0x40 && bytes[i + 2] === 0xdc && bytes[i + 3] <= 0x7f) return true;
  }
  for (let i = 0; i + 3 < bytes.length; i += 1) {
    if (
      bytes[i] === 0xf3 &&
      bytes[i + 1] === 0xa0 &&
      (bytes[i + 2] === 0x80 || bytes[i + 2] === 0x81) &&
      bytes[i + 3] >= 0x80 &&
      bytes[i + 3] <= 0xbf
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Decode a PDF content-stream string's raw byte array using the active `/Tf` font's
 * `/ToUnicode` CMap or `/Encoding` table. Returns `null` when no font-specific decoding
 * applies (or when BOM / Unicode-Tag steganography bytes are present) so callers fall back
 * to standard UTF-16BE / UTF-8 / ASCII / `<hex>` decoding.
 */
function decodePdfBytesWithFont(bytes, activeFont, trimResult = true) {
  if (!activeFont || activeFont.isPassthrough || !bytes || bytes.length === 0) return null;
  if (hasBomOrUnicodeTagBytes(bytes)) return null;

  if (activeFont.toUnicode) {
    const allowAsciiFallback = !activeFont.isIdentity;
    const { text, matched, fallbackCount } = decodeCMapBytes(
      bytes,
      activeFont.toUnicode,
      activeFont.encoding || null,
      allowAsciiFallback
    );
    if (matched > 0 || fallbackCount > 0) {
      const cleaned = text.replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '');
      const out = trimResult ? cleaned.trim() : cleaned;
      if (out.length > 0) return out;
      // Never let a partial whitespace-only CMap erase a string containing printable bytes
      for (let k = 0; k < bytes.length; k += 1) {
        if (bytes[k] >= 0x21 && bytes[k] <= 0x7e) return null;
      }
      return out;
    }
    return null;
  }

  if (activeFont.encoding) {
    let out = '';
    for (let i = 0; i < bytes.length && out.length < MAX_DECODED_CHARS; i += 1) {
      const mapped = activeFont.encoding[bytes[i]] || '';
      if (mapped) {
        const rem = MAX_DECODED_CHARS - out.length;
        out += mapped.length <= rem ? mapped : mapped.slice(0, rem);
      }
    }
    return trimResult ? out.trim() : out;
  }

  return null;
}

/**
 * Check whether a PDF stream dictionary claims to be a binary font/image asset.
 * NEVER skip a stream solely from this dict flag — always combine with `isSafeToSkipBinaryStream`!
 */
function isPdfBinaryAssetStreamDict(normDict) {
  if (!normDict) return false;
  if (/\/Type[ \t\r\n\f\0]{0,16}\/(?:ObjStm|Metadata|XRef)(?![A-Za-z0-9_])/.test(normDict)) return false;
  if (/\/Subtype[ \t\r\n\f\0]{0,16}\/(?:Form|XML)(?![A-Za-z0-9_])/.test(normDict)) return false;
  if (/\/Subtype[ \t\r\n\f\0]{0,16}\/(?:Image|Type1C|CIDFontType0C|OpenType)(?![A-Za-z0-9_])/.test(normDict)) return true;
  if (/\/Length1(?=[ \t\r\n\f\0]|$)/.test(normDict)) return true;
  return false;
}

/**
 * Strictly O(N) linear single-pass probe (zero regex backtracking, zero window truncation):
 * returns `true` if `content` contains PDF text-showing operators (`BT` followed anywhere by
 * `Tj`/`TJ`/`'`/`"`) or a filled rectangle path (`<num> re` followed anywhere by `f`/`F`/`f*`/`B`/`B*`/`b`/`b*`).
 */
function hasPdfContentOperatorsLinear(content) {
  if (!content) return false;
  const n = content.length;
  const resync = { count: 0 };
  let i = 0;
  let sawBT = false;
  let sawNumRe = false;
  let prevTokWasNum = false;
  while (i < n) {
    const ch = content[i];
    if (isPdfWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === '%') {
      i += 1;
      while (i < n && content[i] !== '\n' && content[i] !== '\r') i += 1;
      continue;
    }
    if (ch === '(') {
      i = skipLiteralStr(content, i, n, resync);
      prevTokWasNum = false;
      continue;
    }
    if (ch === '<' && i + 1 < n && content[i + 1] === '<') {
      i += 2;
      prevTokWasNum = false;
      continue;
    }
    if (ch === '>' && i + 1 < n && content[i + 1] === '>') {
      i += 2;
      prevTokWasNum = false;
      continue;
    }
    if (ch === '<') {
      i = skipHexStr(content, i, n, resync);
      prevTokWasNum = false;
      continue;
    }
    if (isPdfDelim(ch)) {
      i += 1;
      prevTokWasNum = false;
      continue;
    }
    const start = i;
    while (i < n && !isPdfDelim(content[i])) i += 1;
    const tok = content.slice(start, i);
    if (tok === 'BT') {
      sawBT = true;
      prevTokWasNum = false;
    } else if (sawBT && (tok === 'Tj' || tok === 'TJ' || tok === "'" || tok === '"')) {
      return true;
    } else if (tok === 're' && prevTokWasNum) {
      sawNumRe = true;
      prevTokWasNum = false;
    } else if (sawNumRe && (tok === 'f' || tok === 'F' || tok === 'f*' || tok === 'B' || tok === 'B*' || tok === 'b' || tok === 'b*')) {
      return true;
    } else {
      const c0 = tok.charCodeAt(0);
      prevTokWasNum = (c0 >= 48 && c0 <= 57) || c0 === 43 || c0 === 45 || c0 === 46;
    }
  }
  return false;
}

function hasBinaryBytesInPrefix(content) {
  const cap = Math.min(content.length, 4096);
  for (let i = 0; i < cap; i += 1) {
    const c = content.charCodeAt(i);
    if (c < 0x09 || (c >= 0x0e && c <= 0x1f) || c === 0x7f || c >= 0x80) {
      return true;
    }
  }
  return false;
}

/**
 * Defense-in-depth binary-asset skip guard (fixes QA-GATE-01 P0-01 & R2-P0-01):
 * A stream is ONLY skipped as a binary font/image blob when ALL hold:
 * 1) Dict declares binary font/image asset (`entry.isBinaryAsset`),
 * 2) Stream has a valid indirect `objKey` AND is NOT referenced as a `/Page /Contents`, `/Form`, or `/AP` stream,
 * 3) Stream actually contains binary bytes (pure printable-ASCII streams are never skipped), AND
 * 4) Linear O(N) scan finds zero PDF `BT ... (Tj|TJ|'|\")` or `<num> re ... f` content-stream operators.
 */
function isSafeToSkipBinaryStream(entry, fontCtx) {
  if (!entry || !entry.isBinaryAsset) return false;
  if (!entry.objKey) return false;
  if (fontCtx && fontCtx.contentStreamObjKeys && fontCtx.contentStreamObjKeys.has(entry.objKey)) {
    return false;
  }
  const content = entry.content || '';
  if (!hasBinaryBytesInPrefix(content)) {
    return false;
  }
  if (hasPdfContentOperatorsLinear(content)) {
    return false;
  }
  return true;
}

return {
    BASE14_PASSTHROUGH_FONT,
    parseToUnicodeCMap,
    decodeCMapBytes,
    buildPdfFontContext,
    decodePdfBytesWithFont,
    isPdfBinaryAssetStreamDict,
    hasPdfContentOperatorsLinear,
    isSafeToSkipBinaryStream,
    decodePdfNameToken,
    parsePdfDictEntries,
    indexPdfObjects,
  };

  })();


  function asciiFromBytes(u8) {
    const parts = [];
    const chunk = 0x8000;
    for (let i = 0; i < u8.length; i += chunk) {
      parts.push(String.fromCharCode.apply(null, u8.subarray(i, i + chunk)));
    }
    return parts.join("");
  }

  function isPdfWhitespace(ch) {
    return ch === " " || ch === "\t" || ch === "\r" || ch === "\n" || ch === "\f" || ch === "\0";
  }

  function isPdfDelimiter(ch) {
    return (
      isPdfWhitespace(ch) ||
      ch === "(" ||
      ch === ")" ||
      ch === "<" ||
      ch === ">" ||
      ch === "[" ||
      ch === "]" ||
      ch === "{" ||
      ch === "}" ||
      ch === "/" ||
      ch === "%"
    );
  }

  function isHexChar(ch) {
    return (
      (ch >= "0" && ch <= "9") ||
      (ch >= "a" && ch <= "f") ||
      (ch >= "A" && ch <= "F")
    );
  }

  function concatChunks(chunks, totalLength) {
    const out = new Uint8Array(totalLength);
    let offset = 0;
    for (let i = 0; i < chunks.length; i += 1) {
      out.set(chunks[i], offset);
      offset += chunks[i].length;
    }
    return out;
  }

  /**
   * Streaming-capped FlateDecode decompression using native DecompressionStream.
   * Aborts immediately if a crafted zip bomb exceeds `maxBytes` so browser RAM cannot OOM.
   * Returns `{ bytes: Uint8Array | null, exceeded: boolean }`.
   */
  async function tryInflateBytesBounded(rawBytes, maxBytes) {
    if (typeof DecompressionStream !== "function" || maxBytes <= 0) {
      return { bytes: null, exceeded: false };
    }
    if (rawBytes.length <= 0) return { bytes: new Uint8Array(0), exceeded: false };
    let trimmedEnd = rawBytes.length;
    while (trimmedEnd > 0 && (rawBytes[trimmedEnd - 1] === 10 || rawBytes[trimmedEnd - 1] === 13)) {
      trimmedEnd -= 1;
    }
    const candidates = trimmedEnd < rawBytes.length && trimmedEnd > 0
      ? [rawBytes, rawBytes.subarray(0, trimmedEnd)]
      : [rawBytes];

    for (const slice of candidates) {
      for (const algo of ["deflate", "deflate-raw"]) {
      let exceeded = false;
      let ds;
      try {
        ds = new DecompressionStream(algo);
      } catch {
        continue;
      }
      const writer = ds.writable.getWriter();
      const reader = ds.readable.getReader();
      const writePromise = (async () => {
        try {
          await writer.write(slice);
          await writer.close();
        } catch {
          // Expected when reader cancels early or stream is malformed
        }
      })();

      const chunks = [];
      let total = 0;
      let failed = false;
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          if (value && value.byteLength > 0) {
            total += value.byteLength;
            if (total > maxBytes) {
              exceeded = true;
              try {
                await reader.cancel();
              } catch {
                // ignore
              }
              try {
                await writer.abort();
              } catch {
                // ignore
              }
              break;
            }
            chunks.push(value);
          }
        }
      } catch {
        failed = true;
      } finally {
        try {
          reader.releaseLock();
        } catch {
          // ignore
        }
        await writePromise;
      }

      if (exceeded) {
        return { bytes: null, exceeded: true };
      }
      if (!failed) {
        return { bytes: concatChunks(chunks, total), exceeded: false };
      }
      }
    }
    return { bytes: null, exceeded: false };
  }

  function decodeBytesToCleanString(bytes) {
    if (!bytes || bytes.length === 0) return "";
    if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
      const evenEnd = bytes.length - (bytes.length % 2);
      const body = bytes.subarray(2, evenEnd);
      if (UTF16BE_DECODER) {
        return UTF16BE_DECODER.decode(body).replace(/[\x00-\x1f\x7f\ufffd]+/g, " ").replace(/\s+/g, " ").trim();
      }
      let out = "";
      for (let i = 0; i + 1 < body.length; i += 2) {
        out += String.fromCharCode((body[i] << 8) | body[i + 1]);
      }
      return out.replace(/[\x00-\x1f\x7f]+/g, " ").replace(/\s+/g, " ").trim();
    }
    if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
      const evenEnd = bytes.length - (bytes.length % 2);
      const body = bytes.subarray(2, evenEnd);
      if (UTF16LE_DECODER) {
        return UTF16LE_DECODER.decode(body).replace(/[\x00-\x1f\x7f\ufffd]+/g, " ").replace(/\s+/g, " ").trim();
      }
      let out = "";
      for (let i = 0; i + 1 < body.length; i += 2) {
        out += String.fromCharCode((body[i + 1] << 8) | body[i]);
      }
      return out.replace(/[\x00-\x1f\x7f]+/g, " ").replace(/\s+/g, " ").trim();
    }
    if (UTF8_DECODER) {
      const u8Text = UTF8_DECODER.decode(bytes);
      if (!u8Text.includes("\ufffd")) {
        return u8Text.replace(/[\x00-\x1f\x7f-\x9f]+/g, " ").replace(/\s+/g, " ").trim();
      }
    }
    let latin = "";
    for (let i = 0; i < bytes.length; i += 1) {
      const b = bytes[i];
      if ((b >= 0x20 && b <= 0x7e) || b >= 0xa0) {
        latin += String.fromCharCode(b);
      } else {
        latin += " ";
      }
    }
    return latin.replace(/\s+/g, " ").trim();
  }

  function hexToUint8(rawHex, maxHexChars) {
    let clean = "";
    const limit = Math.min(rawHex.length, maxHexChars || 4096);
    for (let i = 0; i < limit; i += 1) {
      if (isHexChar(rawHex[i])) clean += rawHex[i];
    }
    if (!clean) return new Uint8Array(0);
    if (clean.length % 2 === 1) clean += "0";
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i += 1) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function decodeHexStringToken(rawHex, trimResult, activeFont) {
    const doTrim = trimResult !== false;
    const bytes = hexToUint8(rawHex, 32768);
    if (bytes.length === 0) return "";
    if (activeFont) {
      const fontDec = PdfCMap.decodePdfBytesWithFont(bytes, activeFont, doTrim);
      if (fontDec !== null) return fontDec;
    }
    if (bytes.length >= 2 && ((bytes[0] === 0xfe && bytes[1] === 0xff) || (bytes[0] === 0xff && bytes[1] === 0xfe))) {
      const dec = decodeBytesToCleanString(bytes);
      return dec || "<hex>";
    }
    let allPrintableAscii = true;
    for (let i = 0; i < bytes.length; i += 1) {
      if (bytes[i] < 0x20 || bytes[i] > 0x7e) {
        allPrintableAscii = false;
        break;
      }
    }
    if (allPrintableAscii) {
      const ascii = asciiFromBytes(bytes);
      return (doTrim ? ascii.trim() : ascii) || "<hex>";
    }
    if (UTF8_DECODER) {
      const u8Text = UTF8_DECODER.decode(bytes);
      if (!u8Text.includes("\ufffd")) {
        const clean = u8Text.replace(/[\x00-\x1f\x7f-\x9f]+/g, " ").replace(/\s+/g, " ");
        const out = doTrim ? clean.trim() : clean;
        if (out.length > 0) return out;
      }
    }
    return "<hex>";
  }

  function decodePdfHexMetadata(rawHex) {
    const bytes = hexToUint8(rawHex, 2048);
    if (bytes.length === 0) return "";
    return decodeBytesToCleanString(bytes);
  }

  /**
   * ISO 32000-1 literal string scanner handling nested parens, backslash escapes,
   * line continuations, octal codes `\ddd`, and UTF-16BE/LE BOMs inside literal strings.
   */
  function scanPdfLiteralString(str, startIdx, endIdx, captureText, trimResult, activeFont) {
    let i = startIdx + 1;
    let depth = 1;
    const rawBytes = captureText ? [] : null;
    while (i < endIdx && depth > 0) {
      const ch = str[i];
      if (ch === "\\" && i + 1 < endIdx) {
        const nxt = str[i + 1];
        if (nxt === "\r") {
          i += i + 2 < endIdx && str[i + 2] === "\n" ? 3 : 2;
          continue;
        }
        if (nxt === "\n") {
          i += 2;
          continue;
        }
        if (nxt >= "0" && nxt <= "7") {
          let oct = nxt;
          let step = 2;
          if (i + 2 < endIdx && str[i + 2] >= "0" && str[i + 2] <= "7") {
            oct += str[i + 2];
            step = 3;
            if (i + 3 < endIdx && str[i + 3] >= "0" && str[i + 3] <= "7") {
              oct += str[i + 3];
              step = 4;
            }
          }
          if (rawBytes && rawBytes.length < 4096) rawBytes.push(parseInt(oct, 8) & 0xff);
          i += step;
          continue;
        }
        if (rawBytes && rawBytes.length < 4096) {
          if (nxt === "n") rawBytes.push(0x0a);
          else if (nxt === "r") rawBytes.push(0x0d);
          else if (nxt === "t") rawBytes.push(0x09);
          else if (nxt === "b") rawBytes.push(0x08);
          else if (nxt === "f") rawBytes.push(0x0c);
          else rawBytes.push(nxt.charCodeAt(0) & 0xff);
        }
        i += 2;
        continue;
      }
      if (ch === "(") {
        depth += 1;
      } else if (ch === ")") {
        depth -= 1;
        if (depth === 0) {
          i += 1;
          break;
        }
      }
      if (rawBytes && rawBytes.length < 4096) rawBytes.push(ch.charCodeAt(0) & 0xff);
      i += 1;
    }
    let text = "";
    if (rawBytes && rawBytes.length > 0) {
      const rawU8 = new Uint8Array(rawBytes);
      const doTrim = trimResult !== false;
      const fontDec = activeFont ? PdfCMap.decodePdfBytesWithFont(rawU8, activeFont, doTrim) : null;
      text = fontDec !== null ? fontDec : decodeBytesToCleanString(rawU8);
    }
    return { text, next: i, closed: depth === 0 };
  }

  function applyCtm(ctm, x, y) {
    return [ctm[0] * x + ctm[2] * y + ctm[4], ctm[1] * x + ctm[3] * y + ctm[5]];
  }

  function concatCtm(m, c) {
    const next = [
      m[0] * c[0] + m[1] * c[2],
      m[0] * c[1] + m[1] * c[3],
      m[2] * c[0] + m[3] * c[2],
      m[2] * c[1] + m[3] * c[3],
      m[4] * c[0] + m[5] * c[2] + c[4],
      m[4] * c[1] + m[5] * c[3] + c[5],
    ];
    return next.every(Number.isFinite) ? next : c;
  }

  function getTrailingNums(opStack, count) {
    if (opStack.length < count) return null;
    const out = [];
    const start = opStack.length - count;
    for (let k = start; k < opStack.length; k += 1) {
      if (opStack[k].type !== "num") return null;
      out.push(opStack[k].val);
    }
    return out;
  }

  function getAllTrailingNums(opStack) {
    const out = [];
    for (let k = opStack.length - 1; k >= 0; k -= 1) {
      if (opStack[k].type !== "num") break;
      out.push(opStack[k].val);
    }
    out.reverse();
    return out;
  }

  function isRedactionPlaceholder(text) {
    return /^\[?\s*REDACTED\s*\]?$/i.test(String(text || "").trim());
  }

  function spanOverlapsRect(sp, rc) {
    return sp.x >= rc.x1 - 8 && sp.x <= rc.x2 + 4 && sp.y >= rc.y1 - 8 && sp.y <= rc.y2 + 8;
  }

  /**
   * Single-pass O(N) PDF stream classifier & bounded FlateDecode decompressor.
   */
  function normalizePdfDictNames(text) {
    if (!text || !text.includes("#")) return text;
    return text.replace(/\/([^\s()<>\[\]{}\/%]+)/g, (_m, name) => "/" + PdfCMap.decodePdfNameToken(name));
  }

  async function inspectPdfStreams(u8, latin1) {
    const streams = [];
    const streamByObj = new Map();
    const filteredRanges = [];
    const allStreamRanges = [];
    let streamCount = 0;
    let flateDecompressed = 0;
    let uninspectedStreams = 0;
    let totalInflatedBytes = 0;
    let hitBudgetCap = false;
    let malformedParenResyncs = 0;

    const n = latin1.length;
    let i = 0;
    let dictDepth = 0;
    let currentDictStart = -1;
    let lastDictStr = null;
    let currentObjKey = null;
    let tokPrev2 = "";
    let tokPrev1 = "";

    while (i < n) {
      const ch = latin1[i];
      if (isPdfWhitespace(ch)) {
        i += 1;
        continue;
      }
      if (ch === "%") {
        i += 1;
        while (i < n && latin1[i] !== "\n" && latin1[i] !== "\r") i += 1;
        continue;
      }
      if (ch === "(") {
        const openPos = i;
        const scanLimit = Math.min(n, openPos + 65536);
        const lit = scanPdfLiteralString(latin1, openPos, scanLimit, false);
        if (lit.closed) {
          i = lit.next;
        } else {
          uninspectedStreams += 1;
          if (malformedParenResyncs < 8) {
            malformedParenResyncs += 1;
            i = openPos + 1;
          } else {
            i = scanLimit;
          }
        }
        if (dictDepth === 0) lastDictStr = null;
        continue;
      }
      if (ch === "<" && i + 1 < n && latin1[i + 1] === "<") {
        if (dictDepth === 0) {
          currentDictStart = i;
          lastDictStr = null;
        }
        dictDepth += 1;
        i += 2;
        continue;
      }
      if (ch === ">" && i + 1 < n && latin1[i + 1] === ">") {
        if (dictDepth > 0) {
          dictDepth -= 1;
          if (dictDepth === 0 && currentDictStart !== -1) {
            lastDictStr = latin1.slice(currentDictStart, i + 2);
            currentDictStart = -1;
          }
        }
        i += 2;
        continue;
      }
      if (ch === "<") {
        i = skipHexStringIfValid(latin1, i, n);
        if (dictDepth === 0) lastDictStr = null;
        continue;
      }

      if (
        dictDepth === 0 &&
        latin1.startsWith("stream", i) &&
        (i === 0 || isPdfDelimiter(latin1[i - 1]))
      ) {
        let afterKw = i + 6;
        const trailCap = Math.min(n, afterKw + 64);
        while (afterKw < trailCap && (latin1[afterKw] === " " || latin1[afterKw] === "\t")) {
          afterKw += 1;
        }
        let dataStart = -1;
        if (afterKw + 1 < n && latin1[afterKw] === "\r" && latin1[afterKw + 1] === "\n") {
          dataStart = afterKw + 2;
        } else if (afterKw < n && (latin1[afterKw] === "\n" || latin1[afterKw] === "\r")) {
          dataStart = afterKw + 1;
        }
        if (dataStart !== -1) {
          const dictStr = lastDictStr;
          lastDictStr = null;

          let endIdx = -1;
          let declaredLen = -1;
          if (dictStr) {
            const lenMatch = dictStr.match(
              /\/Length[ \t\r\n]{1,16}(\d{1,12})\b(?![ \t\r\n]{1,16}\d{1,12}[ \t\r\n]{1,16}R)/
            );
            if (lenMatch) {
              const parsed = Number(lenMatch[1]);
              if (Number.isSafeInteger(parsed) && parsed >= 0 && dataStart + parsed <= n) {
                let ws = dataStart + parsed;
                const wsCap = Math.min(n, ws + 32);
                while (ws < wsCap && isPdfWhitespace(latin1[ws])) ws += 1;
                if (latin1.startsWith("endstream", ws)) {
                  declaredLen = parsed;
                  endIdx = ws;
                }
              }
            }
          }
          if (endIdx === -1) {
            endIdx = latin1.indexOf("endstream", dataStart);
          }
          if (endIdx === -1) {
            if (dictStr === null || /\/Filter\b/.test(dictStr)) {
              uninspectedStreams += 1;
            }
            break;
          }
          i = endIdx + "endstream".length;
          streamCount += 1;
          allStreamRanges.push([dataStart, endIdx]);

          let dataEnd = declaredLen >= 0 && dataStart + declaredLen <= endIdx ? dataStart + declaredLen : endIdx;
          if (declaredLen < 0) {
            if (dataEnd > dataStart && u8[dataEnd - 1] === 0x0a) dataEnd -= 1;
            if (dataEnd > dataStart && u8[dataEnd - 1] === 0x0d) dataEnd -= 1;
          }

          if (dictStr === null) {
            uninspectedStreams += 1;
            if (dataEnd > dataStart) {
              const entry = {
                index: streamCount,
                objKey: currentObjKey,
                dict: null,
                isObjStm: false,
                isBinaryAsset: false,
                content: latin1.slice(dataStart, dataEnd),
              };
              streams.push(entry);
              if (currentObjKey) streamByObj.set(currentObjKey, entry);
            }
            continue;
          }

          const normDict = normalizePdfDictNames(dictStr);
          const isObjStm = /\/Type[ \t\r\n]{0,16}\/ObjStm\b/.test(normDict);
          const isBinaryAsset = PdfCMap.isPdfBinaryAssetStreamDict(normDict);
          const filterListMatch = normDict.match(/\/Filter[ \t\r\n]{0,16}\[([^\]]*)\]/);
          const filterSingleMatch = !filterListMatch
            ? normDict.match(/\/Filter[ \t\r\n]{0,16}(\/[A-Za-z0-9]+)/)
            : null;
          const filters = filterListMatch
            ? filterListMatch[1].match(/\/[A-Za-z0-9]+/g) || []
            : filterSingleMatch
              ? [filterSingleMatch[1]]
              : [];

          if (filters.length === 0) {
            if (dataEnd > dataStart) {
              const entry = {
                index: streamCount,
                objKey: currentObjKey,
                dict: normDict,
                isObjStm,
                isBinaryAsset,
                content: latin1.slice(dataStart, dataEnd),
              };
              streams.push(entry);
              if (currentObjKey) streamByObj.set(currentObjKey, entry);
            }
            continue;
          }

          filteredRanges.push([dataStart, endIdx]);

          const isImageOnlyFilter =
            filters.length > 0 &&
            filters.every(
              (fn) =>
                fn === "/DCTDecode" ||
                fn === "/JPXDecode" ||
                fn === "/CCITTFaxDecode" ||
                fn === "/JBIG2Decode"
            );

          if (isImageOnlyFilter) {
            continue;
          }

          if (filters.length !== 1 || (filters[0] !== "/FlateDecode" && filters[0] !== "/Fl")) {
            uninspectedStreams += 1;
            continue;
          }

          if (flateDecompressed >= MAX_FLATE_STREAMS || totalInflatedBytes >= MAX_TOTAL_INFLATED) {
            hitBudgetCap = true;
            uninspectedStreams += 1;
            continue;
          }

          if (dataEnd <= dataStart) continue;

          const remainingBudget = Math.min(
            MAX_INFLATED_PER_STREAM,
            MAX_TOTAL_INFLATED - totalInflatedBytes
          );
          const res = await tryInflateBytesBounded(u8.subarray(dataStart, dataEnd), remainingBudget);
          if (res.exceeded) {
            hitBudgetCap = true;
            uninspectedStreams += 1;
            continue;
          }
          if (res.bytes === null) {
            uninspectedStreams += 1;
            continue;
          }
          flateDecompressed += 1;
          totalInflatedBytes += res.bytes.length;
          const entry = {
            index: streamCount,
            objKey: currentObjKey,
            dict: normDict,
            isObjStm,
            isBinaryAsset,
            content: asciiFromBytes(res.bytes),
          };
          streams.push(entry);
          if (currentObjKey) streamByObj.set(currentObjKey, entry);
          continue;
        }
      }

      if (dictDepth === 0) {
        lastDictStr = null;
        if (!isPdfDelimiter(ch)) {
          const tStart = i;
          while (i < n && !isPdfDelimiter(latin1[i])) i += 1;
          const tok = latin1.slice(tStart, i);
          if (tok === "obj" && /^\d+$/.test(tokPrev2) && /^\d+$/.test(tokPrev1)) {
            currentObjKey = tokPrev2 + " " + tokPrev1;
            tokPrev2 = "";
            tokPrev1 = "";
          } else if (tok === "endobj") {
            currentObjKey = null;
            tokPrev2 = "";
            tokPrev1 = "";
          } else {
            tokPrev2 = tokPrev1;
            tokPrev1 = tok;
          }
          continue;
        }
        tokPrev2 = "";
        tokPrev1 = "";
      }
      i += 1;
    }

    const stripRanges = (ranges) => {
      if (ranges.length === 0) return latin1;
      const chunks = [];
      let pos = 0;
      for (const [rs, re] of ranges) {
        if (rs > pos) chunks.push(latin1.slice(pos, rs));
        chunks.push("\n");
        pos = re;
      }
      if (pos < latin1.length) chunks.push(latin1.slice(pos));
      return chunks.join("");
    };

    const strippedLatin1 = stripRanges(filteredRanges);
    const nonStreamLatin1 = stripRanges(allStreamRanges);

    return {
      streams,
      streamByObj,
      strippedLatin1,
      nonStreamLatin1,
      streamCount,
      flateDecompressed,
      uninspectedStreams,
      hitBudgetCap,
    };
  }

  /**
   * Unified single-pass O(N) CTM-aware content-stream parser.
   */
  function extractContentSpansAndDarkRects(streamContent, state, fontTable) {
    const spans = [];
    const rects = [];
    const n = streamContent.length;
    let i = 0;
    let dictDepth = 0;
    let darkFill = true;
    let ctm = [1, 0, 0, 1, 0, 0];
    let activeFont = null;
    const gsStack = [];
    let inText = false;
    let canCoalesce = false;
    let tm = [1, 0, 0, 1, 0, 0];
    let tlm = [1, 0, 0, 1, 0, 0];
    let tl = 0;
    const opStack = [];
    let pendingPaths = [];
    let currentBbox = null;

    const pushOp = (item) => {
      if (opStack.length >= 16) opStack.shift();
      opStack.push(item);
    };

    const resetStreamState = () => {
      darkFill = true;
      ctm = [1, 0, 0, 1, 0, 0];
      activeFont = null;
      gsStack.length = 0;
      inText = false;
      canCoalesce = false;
      tm = [1, 0, 0, 1, 0, 0];
      tlm = [1, 0, 0, 1, 0, 0];
      tl = 0;
      opStack.length = 0;
      pendingPaths = [];
      currentBbox = null;
    };

    const hasUnicodeTagSurrogate = (s) => /[\udb40][\udc00-\udc7f]/.test(s);

    const emitTextSpan = (text) => {
      if (!text) return;
      const isTagSpan = hasUnicodeTagSurrogate(text);
      if (
        canCoalesce &&
        !isTagSpan &&
        spans.length > 0 &&
        text !== "<hex>" &&
        spans[spans.length - 1].text !== "<hex>" &&
        !hasUnicodeTagSurrogate(spans[spans.length - 1].text)
      ) {
        const prev = spans[spans.length - 1];
        if (prev.text.length + text.length <= 16384) {
          prev.text += text;
          return;
        }
      }
      const [px, py] = applyCtm(ctm, tm[4], tm[5]);
      if (!Number.isFinite(px) || !Number.isFinite(py)) return;
      if (state.totalSpans >= MAX_SPANS_TOTAL) {
        state.hitCap = true;
        return;
      }
      state.totalSpans += 1;
      spans.push({ text, x: Math.round(px * 100) / 100, y: Math.round(py * 100) / 100 });
      canCoalesce = !isTagSpan && text !== "<hex>";
    };

    while (i < n) {
      const ch = streamContent[i];
      if (isPdfWhitespace(ch)) {
        i += 1;
        continue;
      }
      if (ch === "%") {
        i += 1;
        while (i < n && streamContent[i] !== "\n" && streamContent[i] !== "\r") i += 1;
        continue;
      }
      if (ch === "(") {
        const res = scanPdfLiteralString(streamContent, i, n, dictDepth === 0 && inText, false, dictDepth === 0 && inText ? activeFont : null);
        if (dictDepth === 0) {
          if (inText) pushOp({ type: "str", text: res.text });
          else opStack.length = 0;
        }
        i = res.next;
        continue;
      }
      if (ch === "<" && i + 1 < n && streamContent[i + 1] === "<") {
        dictDepth += 1;
        opStack.length = 0;
        i += 2;
        continue;
      }
      if (ch === ">" && i + 1 < n && streamContent[i + 1] === ">") {
        if (dictDepth > 0) dictDepth -= 1;
        opStack.length = 0;
        i += 2;
        continue;
      }
      if (ch === "<") {
        const close = streamContent.indexOf(">", i + 1);
        if (close === -1) {
          i = n;
          break;
        }
        if (dictDepth === 0) {
          if (inText) {
            pushOp({ type: "hex", text: decodeHexStringToken(streamContent.slice(i + 1, close), false, activeFont) });
          } else {
            opStack.length = 0;
          }
        }
        i = close + 1;
        continue;
      }
      if (dictDepth > 0) {
        i += 1;
        continue;
      }
      if (ch === "[") {
        i += 1;
        if (inText) {
          let parts = "";
          let arrDepth = 1;
          while (i < n && arrDepth > 0) {
            const ac = streamContent[i];
            if (ac === "(") {
              const res = scanPdfLiteralString(streamContent, i, n, true, false, activeFont);
              if (res.text && parts.length < 16384) parts += res.text;
              i = res.next;
            } else if (
              (ac === "<" && i + 1 < n && streamContent[i + 1] === "<") ||
              (ac === ">" && i + 1 < n && streamContent[i + 1] === ">")
            ) {
              i += 2;
            } else if (ac === "<") {
              const close = streamContent.indexOf(">", i + 1);
              if (close === -1) {
                i = n;
                break;
              }
              const dec = decodeHexStringToken(streamContent.slice(i + 1, close), false, activeFont);
              if (dec && parts.length < 16384) parts += dec;
              i = close + 1;
            } else if (ac === "%") {
              i += 1;
              while (i < n && streamContent[i] !== "\n" && streamContent[i] !== "\r") i += 1;
            } else if (ac === "-" || ac === "+" || (ac >= "0" && ac <= "9") || ac === ".") {
              const ns = i;
              i += 1;
              while (i < n && !isPdfDelimiter(streamContent[i])) i += 1;
              const nTok = streamContent.slice(ns, i);
              if (nTok.length <= 32 && NUM_TOKEN_RE.test(nTok)) {
                const nv = Number(nTok);
                if (Number.isFinite(nv) && nv <= -180 && parts.length > 0 && parts.length < 16384 && !/\s$/.test(parts)) {
                  parts += " ";
                }
              }
            } else if (ac === "[") {
              arrDepth += 1;
              i += 1;
            } else if (ac === "]") {
              arrDepth -= 1;
              i += 1;
            } else {
              i += 1;
            }
          }
          pushOp({ type: "arr", text: parts });
        } else {
          let arrDepth = 1;
          while (i < n && arrDepth > 0) {
            const ac = streamContent[i];
            if (ac === "(") {
              i = scanPdfLiteralString(streamContent, i, n, false).next;
            } else if (
              (ac === "<" && i + 1 < n && streamContent[i + 1] === "<") ||
              (ac === ">" && i + 1 < n && streamContent[i + 1] === ">")
            ) {
              i += 2;
            } else if (ac === "<") {
              const close = streamContent.indexOf(">", i + 1);
              i = close === -1 ? n : close + 1;
            } else if (ac === "%") {
              i += 1;
              while (i < n && streamContent[i] !== "\n" && streamContent[i] !== "\r") i += 1;
            } else if (ac === "[") {
              arrDepth += 1;
              i += 1;
            } else if (ac === "]") {
              arrDepth -= 1;
              i += 1;
            } else {
              i += 1;
            }
          }
          opStack.length = 0;
        }
        continue;
      }
      if (ch === "/") {
        const start = i;
        i += 1;
        while (i < n && !isPdfDelimiter(streamContent[i])) i += 1;
        pushOp({ type: "name", val: streamContent.slice(start, i) });
        continue;
      }
      if (ch === "]" || ch === "{" || ch === "}" || ch === ")" || ch === ">") {
        i += 1;
        opStack.length = 0;
        continue;
      }

      const start = i;
      while (i < n && !isPdfDelimiter(streamContent[i])) i += 1;
      const tok = streamContent.slice(start, i);

      if (tok.length <= 64 && NUM_TOKEN_RE.test(tok)) {
        const v = Number(tok);
        if (Number.isFinite(v)) pushOp({ type: "num", val: v });
        continue;
      }

      if (tok === "stream" || tok === "endstream" || tok === "endobj") {
        resetStreamState();
      } else if (tok === "BT") {
        inText = true;
        canCoalesce = false;
        tm = [1, 0, 0, 1, 0, 0];
        tlm = [1, 0, 0, 1, 0, 0];
        opStack.length = 0;
      } else if (tok === "ET") {
        inText = false;
        canCoalesce = false;
        opStack.length = 0;
      } else if (tok === "Tf") {
        if (fontTable && opStack.length >= 2) {
          const fItem = opStack[opStack.length - 2];
          if (fItem && fItem.type === "name") {
            const normName = "/" + PdfCMap.decodePdfNameToken(fItem.val.slice(1));
            activeFont = fontTable.get(normName) || null;
          }
        }
        opStack.length = 0;
      } else if (inText && tok === "Tm") {
        const vals = getTrailingNums(opStack, 6);
        if (vals) {
          tm = vals;
          tlm = vals.slice();
          canCoalesce = false;
        }
        opStack.length = 0;
      } else if (inText && (tok === "Td" || tok === "TD")) {
        const vals = getTrailingNums(opStack, 2);
        if (vals) {
          if (tok === "TD") tl = -vals[1];
          tlm = concatCtm([1, 0, 0, 1, vals[0], vals[1]], tlm);
          tm = tlm.slice();
          canCoalesce = false;
        }
        opStack.length = 0;
      } else if (tok === "TL") {
        const vals = getTrailingNums(opStack, 1);
        if (vals) tl = vals[0];
        opStack.length = 0;
      } else if (inText && tok === "T*") {
        tlm = concatCtm([1, 0, 0, 1, 0, -tl], tlm);
        tm = tlm.slice();
        canCoalesce = false;
        opStack.length = 0;
      } else if (inText && tok === "Tj") {
        const top = opStack[opStack.length - 1];
        if (top && (top.type === "str" || top.type === "hex") && top.text) {
          emitTextSpan(top.text);
        }
        opStack.length = 0;
      } else if (inText && (tok === "'" || tok === '"')) {
        tlm = concatCtm([1, 0, 0, 1, 0, -tl], tlm);
        tm = tlm.slice();
        canCoalesce = false;
        const top = opStack[opStack.length - 1];
        if (top && (top.type === "str" || top.type === "hex") && top.text) {
          emitTextSpan(top.text);
        }
        opStack.length = 0;
      } else if (inText && tok === "TJ") {
        const top = opStack[opStack.length - 1];
        if (top && top.type === "arr" && top.text) {
          emitTextSpan(top.text);
        }
        opStack.length = 0;
      } else if (tok === "q") {
        canCoalesce = false;
        if (gsStack.length < 64) {
          gsStack.push({ darkFill, ctm: ctm.slice(), tl, activeFont });
        } else {
          state.hitCap = true;
        }
        opStack.length = 0;
      } else if (tok === "Q") {
        canCoalesce = false;
        if (gsStack.length > 0) {
          const prev = gsStack.pop();
          darkFill = prev.darkFill;
          ctm = prev.ctm;
          tl = prev.tl;
          activeFont = prev.activeFont;
        }
        opStack.length = 0;
      } else if (tok === "cm") {
        canCoalesce = false;
        const vals = getTrailingNums(opStack, 6);
        if (vals) ctm = concatCtm(vals, ctm);
        opStack.length = 0;
      } else if (tok === "cs") {
        const top = opStack[opStack.length - 1];
        if (top && top.type === "name") {
          if (DARK_RESET_CS.has(top.val)) darkFill = true;
          else if (top.val === "/Pattern") darkFill = false;
        }
        opStack.length = 0;
      } else if (tok === "g") {
        const vals = getTrailingNums(opStack, 1);
        if (vals) darkFill = vals[0] >= 0 && vals[0] <= 0.15;
        opStack.length = 0;
      } else if (tok === "rg") {
        const vals = getTrailingNums(opStack, 3);
        if (vals) {
          darkFill =
            vals[0] >= 0 && vals[0] <= 0.15 &&
            vals[1] >= 0 && vals[1] <= 0.15 &&
            vals[2] >= 0 && vals[2] <= 0.15;
        }
        opStack.length = 0;
      } else if (tok === "k") {
        const vals = getTrailingNums(opStack, 4);
        if (vals) {
          darkFill = vals[3] >= 0.85 || (vals[0] >= 0.7 && vals[1] >= 0.7 && vals[2] >= 0.7);
        }
        opStack.length = 0;
      } else if (tok === "sc" || tok === "scn") {
        const top = opStack[opStack.length - 1];
        if (top && top.type === "name") {
          darkFill = false;
        } else {
          const vals = getAllTrailingNums(opStack);
          if (vals.length === 1) {
            darkFill = vals[0] >= 0 && vals[0] <= 0.15;
          } else if (vals.length === 3) {
            darkFill =
              vals[0] >= 0 && vals[0] <= 0.15 &&
              vals[1] >= 0 && vals[1] <= 0.15 &&
              vals[2] >= 0 && vals[2] <= 0.15;
          } else if (vals.length >= 4) {
            const [c, m, y, k] = vals.slice(-4);
            darkFill = k >= 0.85 || (c >= 0.7 && m >= 0.7 && y >= 0.7);
          } else {
            darkFill = false;
          }
        }
        opStack.length = 0;
      } else if (tok === "re") {
        const vals = getTrailingNums(opStack, 4);
        if (vals) {
          if (pendingPaths.length < 256) {
            const [x, y, w, h] = vals;
            const p0 = applyCtm(ctm, x, y);
            const p1 = applyCtm(ctm, x + w, y);
            const p2 = applyCtm(ctm, x, y + h);
            const p3 = applyCtm(ctm, x + w, y + h);
            const pts = [p0, p1, p2, p3];
            let x1 = Infinity;
            let y1 = Infinity;
            let x2 = -Infinity;
            let y2 = -Infinity;
            let valid = true;
            for (const [px, py] of pts) {
              if (!Number.isFinite(px) || !Number.isFinite(py)) {
                valid = false;
                break;
              }
              if (px < x1) x1 = px;
              if (px > x2) x2 = px;
              if (py < y1) y1 = py;
              if (py > y2) y2 = py;
            }
            const edgeW = Math.hypot(p1[0] - p0[0], p1[1] - p0[1]);
            const edgeH = Math.hypot(p2[0] - p0[0], p2[1] - p0[1]);
            if (valid && edgeW >= 4 && edgeH >= 4) {
              pendingPaths.push({ count: 4, x1, y1, x2, y2 });
            }
          } else {
            state.hitCap = true;
          }
        }
        currentBbox = null;
        opStack.length = 0;
      } else if (tok === "m") {
        const vals = getTrailingNums(opStack, 2);
        if (vals) {
          if (pendingPaths.length < 256) {
            const [px, py] = applyCtm(ctm, vals[0], vals[1]);
            if (Number.isFinite(px) && Number.isFinite(py)) {
              currentBbox = { count: 1, x1: px, y1: py, x2: px, y2: py, pts: [[px, py]], hasCurve: false, truncated: false };
              pendingPaths.push(currentBbox);
            } else {
              currentBbox = null;
            }
          } else {
            currentBbox = null;
            state.hitCap = true;
          }
        }
        opStack.length = 0;
      } else if (tok === "l" || tok === "c" || tok === "v" || tok === "y") {
        const vals = getTrailingNums(opStack, 2);
        if (currentBbox && vals) {
          const [px, py] = applyCtm(ctm, vals[0], vals[1]);
          if (Number.isFinite(px) && Number.isFinite(py)) {
            currentBbox.count += 1;
            if (px < currentBbox.x1) currentBbox.x1 = px;
            if (px > currentBbox.x2) currentBbox.x2 = px;
            if (py < currentBbox.y1) currentBbox.y1 = py;
            if (py > currentBbox.y2) currentBbox.y2 = py;
            if (tok === "l") {
              if (currentBbox.pts.length < 256) {
                currentBbox.pts.push([px, py]);
              } else {
                currentBbox.truncated = true;
              }
            } else {
              currentBbox.hasCurve = true;
            }
          }
        }
        opStack.length = 0;
      } else if (tok === "h") {
        currentBbox = null;
        opStack.length = 0;
      } else if (
        tok === "f" ||
        tok === "F" ||
        tok === "f*" ||
        tok === "B" ||
        tok === "B*" ||
        tok === "b" ||
        tok === "b*"
      ) {
        canCoalesce = false;
        if (darkFill && pendingPaths.length > 0) {
          for (const box of pendingPaths) {
            if (box.count < 3 || box.x2 - box.x1 < 4 || box.y2 - box.y1 < 4) continue;
            if (box.pts && !box.hasCurve && !box.truncated && polygonMinThickness(box.pts) < 3.99) continue;
            if (state.totalRects >= MAX_RECTS_TOTAL) {
              state.hitCap = true;
              break;
            }
            state.totalRects += 1;
            rects.push({ x1: box.x1, y1: box.y1, x2: box.x2, y2: box.y2 });
          }
        }
        pendingPaths = [];
        currentBbox = null;
        opStack.length = 0;
      } else if (tok === "S" || tok === "s" || tok === "n") {
        pendingPaths = [];
        currentBbox = null;
        opStack.length = 0;
      } else {
        opStack.length = 0;
      }
    }
    return { spans, rects };
  }

  function polygonMinThickness(pts) {
    const n = pts.length;
    if (n < 3) return 0;
    let twiceArea = 0;
    let perimeter = 0;
    for (let i = 0; i < n; i += 1) {
      const [x1, y1] = pts[i];
      const [x2, y2] = pts[(i + 1) % n];
      twiceArea += x1 * y2 - x2 * y1;
      perimeter += Math.hypot(x2 - x1, y2 - y1);
    }
    const area = Math.abs(twiceArea) * 0.5;
    if (perimeter <= 0 || area <= 0) return 0;
    const h = perimeter * 0.5;
    const disc = h * h - 4 * area;
    return disc > 0 ? (h - Math.sqrt(disc)) * 0.5 : h * 0.5;
  }

  function skipHexStringIfValid(text, idx, limit) {
    let j = idx + 1;
    while (j < limit) {
      const c = text.charCodeAt(j);
      const isHex = (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
      const isWs = c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 0;
      if (isHex || isWs) {
        j += 1;
        continue;
      }
      if (c === 62) return j + 1;
      return idx + 1;
    }
    return idx + 1;
  }

  function stripNestedDictsAndLiterals(dict) {
    const out = [];
    const end = dict.length - 2;
    let i = 2;
    let depth = 0;
    while (i < end) {
      const ch = dict[i];
      if (ch === "%") {
        i += 1;
        while (i < end && dict[i] !== "\n" && dict[i] !== "\r") i += 1;
        if (depth === 0) out.push(" ");
        continue;
      }
      if (ch === "(") {
        i = scanPdfLiteralString(dict, i, end, false).next;
        if (depth === 0) out.push(" ");
        continue;
      }
      if (ch === "<") {
        if (i + 1 < end && dict[i + 1] === "<") {
          depth += 1;
          i += 2;
          if (depth === 1) out.push(" ");
          continue;
        }
        const nextHex = skipHexStringIfValid(dict, i, end);
        if (depth === 0) out.push(dict.slice(i, nextHex));
        i = nextHex;
        continue;
      }
      if (ch === ">" && i + 1 < end && dict[i + 1] === ">") {
        if (depth > 0) depth -= 1;
        i += 2;
        continue;
      }
      if (depth === 0) out.push(ch);
      i += 1;
    }
    return out.join("");
  }

  function extractBalancedDictsForPattern(text, anchorRegex, state, maxSpan) {
    const out = [];
    const probe = new RegExp(anchorRegex.source, anchorRegex.flags.replace("g", ""));
    if (!probe.test(text)) return out;
    const re = new RegExp(anchorRegex.source, anchorRegex.flags.includes("g") ? anchorRegex.flags : anchorRegex.flags + "g");
    const spanLimit = maxSpan || 16384;
    const fwdBudget = Math.max(text.length * 2, 65536);
    let fwdSpent = 0;
    let cursor = 0;
    let malformedParenResyncs = 0;
    const openStack = [];
    const triedDictStarts = new Set();
    const n = text.length;
    let m;
    while ((m = re.exec(text)) !== null) {
      const anchor = m.index;
      const anchorEnd = anchor + m[0].length;
      while (cursor < anchor) {
        const ch = text[cursor];
        if (ch === "%") {
          cursor += 1;
          while (cursor < n && text[cursor] !== "\n" && text[cursor] !== "\r") cursor += 1;
          continue;
        }
        if (ch === "(") {
          const openPos = cursor;
          const scanLimit = Math.min(n, openPos + 65536);
          const lit = scanPdfLiteralString(text, openPos, scanLimit, false);
          if (lit.closed) {
            cursor = lit.next;
          } else {
            if (state) state.hitCap = true;
            if (malformedParenResyncs < 8) {
              malformedParenResyncs += 1;
              cursor = openPos + 1;
            } else {
              cursor = scanLimit;
            }
          }
          continue;
        }
        if (ch === "<") {
          if (cursor + 1 < n && text[cursor + 1] === "<") {
            openStack.push(cursor);
            cursor += 2;
            continue;
          }
          cursor = skipHexStringIfValid(text, cursor, n);
          continue;
        }
        if (ch === ">" && cursor + 1 < n && text[cursor + 1] === ">") {
          if (openStack.length > 0) openStack.pop();
          cursor += 2;
          continue;
        }
        cursor += 1;
      }
      if (cursor > anchor || openStack.length === 0) continue;
      const dictStart = openStack[openStack.length - 1];
      if (anchor - dictStart > spanLimit) continue;
      if (triedDictStarts.has(dictStart)) continue;
      triedDictStarts.add(dictStart);

      const limit = Math.min(n, dictStart + spanLimit);
      let fwd = anchorEnd;
      let fwdDepth = 1;
      let dictEnd = -1;
      while (fwd < limit) {
        fwdSpent += 1;
        if (fwdSpent > fwdBudget) {
          if (state) state.hitCap = true;
          return out;
        }
        const ch = text[fwd];
        if (ch === "%") {
          fwd += 1;
          while (fwd < limit && text[fwd] !== "\n" && text[fwd] !== "\r") fwd += 1;
          continue;
        }
        if (ch === "(") {
          const openPos = fwd;
          const lit = scanPdfLiteralString(text, openPos, limit, false);
          if (lit.closed) {
            fwd = lit.next;
          } else {
            if (state) state.hitCap = true;
            fwd = openPos + 1;
          }
          continue;
        }
        if (ch === "<") {
          if (fwd + 1 < limit && text[fwd + 1] === "<") {
            fwdDepth += 1;
            fwd += 2;
            continue;
          }
          fwd = skipHexStringIfValid(text, fwd, limit);
          continue;
        }
        if (ch === ">" && fwd + 1 < limit && text[fwd + 1] === ">") {
          fwdDepth -= 1;
          fwd += 2;
          if (fwdDepth === 0) {
            dictEnd = fwd;
            break;
          }
          continue;
        }
        fwd += 1;
      }
      if (dictEnd === -1) continue;
      out.push({ match: m, dict: text.slice(dictStart, dictEnd) });
    }
    return out;
  }

  function parseAnnotColorArray(dict, key) {
    const re = new RegExp(
      "/" +
        key +
        "[ \\t\\r\\n]{0,16}\\[([ \\t\\r\\n+\\-\\d.]{0,120})\\]"
    );
    const m = dict.match(re);
    if (!m) return null;
    const parts = m[1].trim().split(/[ \t\r\n]+/).filter(Boolean);
    if (parts.length === 0) return [];
    if (parts.length !== 1 && parts.length !== 3 && parts.length !== 4) return null;
    const nums = parts.map(Number);
    return nums.every(Number.isFinite) ? nums : null;
  }

  function isDarkColorArray(nums) {
    if (!nums) return false;
    if (nums.length === 1) return nums[0] >= 0 && nums[0] <= 0.15;
    if (nums.length === 3) {
      return (
        nums[0] >= 0 && nums[0] <= 0.15 &&
        nums[1] >= 0 && nums[1] <= 0.15 &&
        nums[2] >= 0 && nums[2] <= 0.15
      );
    }
    if (nums.length === 4) {
      return nums[3] >= 0.85 || (nums[0] >= 0.7 && nums[1] >= 0.7 && nums[2] >= 0.7);
    }
    return false;
  }

  function extractDarkAnnotationRects(text, state) {
    const rects = [];
    const hits = extractBalancedDictsForPattern(
      text,
      /\/Subtype[ \t\r\n]{0,16}\/(Square|Redact|Highlight|Ink)\b/g,
      state,
      16384
    );
    for (const { match, dict } of hits) {
      const subtype = match[1];
      const topDict = stripNestedDictsAndLiterals(dict);
      const rm = topDict.match(
        /\/Rect[ \t\r\n]{0,16}\[[ \t\r\n]{0,16}([+\-\d.]{1,24})[ \t\r\n]{1,16}([+\-\d.]{1,24})[ \t\r\n]{1,16}([+\-\d.]{1,24})[ \t\r\n]{1,16}([+\-\d.]{1,24})[ \t\r\n]{0,16}\]/
      );
      if (!rm) continue;
      // Prefer interior fill color (/IC) whenever present so a dark border (/C [0 0 0])
      // around a white box (/IC [1 1 1]) or transparent interior (/IC []) does not false-positive,
      // and a white border (/C [1 1 1]) around a dark fill (/IC [0 0 0] or CMYK [0 0 0 1]) is caught.
      const icNums = parseAnnotColorArray(topDict, "IC");
      const cNums = icNums ? null : parseAnnotColorArray(topDict, "C");
      const isDark =
        subtype === "Redact" ||
        (icNums ? isDarkColorArray(icNums) : isDarkColorArray(cNums));
      if (!isDark) continue;
      const r1 = Number(rm[1]);
      const r2 = Number(rm[2]);
      const r3 = Number(rm[3]);
      const r4 = Number(rm[4]);
      if (!Number.isFinite(r1) || !Number.isFinite(r2) || !Number.isFinite(r3) || !Number.isFinite(r4)) {
        continue;
      }
      const x1 = Math.min(r1, r3);
      const y1 = Math.min(r2, r4);
      const x2 = Math.max(r1, r3);
      const y2 = Math.max(r2, r4);
      if (x2 - x1 < 4 || y2 - y1 < 4) continue;
      if (state.totalRects >= MAX_RECTS_TOTAL) {
        state.hitCap = true;
        break;
      }
      state.totalRects += 1;
      rects.push({ x1, y1, x2, y2, source: "annot_" + subtype.toLowerCase() });
    }
    return rects;
  }

  function findOverlappingSpans(spans, rects, state, crossStreamOnly) {
    const leaked = [];
    let placeholderOnly = false;
    if (spans.length === 0 || rects.length === 0) {
      return { leaked, placeholderOnly };
    }
    const CELL = 64;
    const grid = new Map();
    const largeRects = [];
    let insertions = 0;

    for (const rc of rects) {
      const gx1 = Math.floor((rc.x1 - 8) / CELL);
      const gx2 = Math.floor((rc.x2 + 4) / CELL);
      const gy1 = Math.floor((rc.y1 - 8) / CELL);
      const gy2 = Math.floor((rc.y2 + 8) / CELL);
      const cellCount = (gx2 - gx1 + 1) * (gy2 - gy1 + 1);
      if (cellCount > 32) {
        if (largeRects.length < MAX_LARGE_RECTS) {
          largeRects.push(rc);
        } else {
          state.hitCap = true;
        }
        continue;
      }
      if (insertions + cellCount > MAX_GRID_INSERTIONS) {
        state.hitCap = true;
        break;
      }
      for (let gx = gx1; gx <= gx2; gx += 1) {
        for (let gy = gy1; gy <= gy2; gy += 1) {
          const key = gx + "," + gy;
          let arr = grid.get(key);
          if (!arr) {
            arr = [];
            grid.set(key, arr);
          }
          arr.push(rc);
          insertions += 1;
        }
      }
    }

    let checks = 0;
    for (const sp of spans) {
      const key = Math.floor(sp.x / CELL) + "," + Math.floor(sp.y / CELL);
      const arr = grid.get(key);
      let hit = false;
      if (arr) {
        for (const rc of arr) {
          if (crossStreamOnly && rc.streamIndex === sp.streamIndex) continue;
          checks += 1;
          if (spanOverlapsRect(sp, rc)) {
            hit = true;
            break;
          }
          if (checks >= MAX_OVERLAP_CHECKS) {
            state.hitCap = true;
            return { leaked, placeholderOnly };
          }
        }
      }
      if (!hit && largeRects.length > 0) {
        for (const rc of largeRects) {
          if (crossStreamOnly && rc.streamIndex === sp.streamIndex) continue;
          checks += 1;
          if (spanOverlapsRect(sp, rc)) {
            hit = true;
            break;
          }
          if (checks >= MAX_OVERLAP_CHECKS) {
            state.hitCap = true;
            return { leaked, placeholderOnly };
          }
        }
      }
      if (hit) {
        if (isRedactionPlaceholder(sp.text)) {
          placeholderOnly = true;
        } else {
          sp._reported = true;
          leaked.push(sp.text);
        }
      }
    }
    return { leaked, placeholderOnly };
  }

  function parseBoxNumbers(corpora, boxName) {
    const re = new RegExp(
      "/" +
        boxName +
        "[ \\t\\r\\n]{0,16}\\[[ \\t\\r\\n]{0,16}([+\\-\\d.]{1,24})[ \\t\\r\\n]{1,16}([+\\-\\d.]{1,24})[ \\t\\r\\n]{1,16}([+\\-\\d.]{1,24})[ \\t\\r\\n]{1,16}([+\\-\\d.]{1,24})[ \\t\\r\\n]{0,16}\\]"
    );
    for (const txt of corpora) {
      const m = txt.match(re);
      if (m) {
        const nums = m.slice(1, 5).map(Number);
        if (nums.every(Number.isFinite)) return nums;
      }
    }
    return null;
  }

  /**
   * Lexical key-value string extractor handling both escaped literal strings `(...)`
   * and hex strings `<...>` (UTF-16BE/LE/UTF-8/Latin-1) after a PDF dictionary `/Key`.
   */
  function extractKeyStringValues(corpora, keyName, maxResults) {
    const out = [];
    const seen = new Set();
    const keyRe = new RegExp("/" + keyName + "(?=[\\s(<])", "g");
    const limit = maxResults || 20;

    for (const txt of corpora) {
      keyRe.lastIndex = 0;
      let nextCloseAngle = -2;
      let m;
      while ((m = keyRe.exec(txt)) !== null) {
        let p = m.index + keyName.length + 1;
        const wsCap = Math.min(txt.length, p + 32);
        while (p < wsCap && isPdfWhitespace(txt[p])) p += 1;
        if (p >= txt.length) break;

        let val = "";
        if (txt[p] === "(") {
          const res = scanPdfLiteralString(txt, p, txt.length, true);
          val = res.text;
          keyRe.lastIndex = Math.max(keyRe.lastIndex, res.next);
        } else if (txt[p] === "<" && txt[p + 1] !== "<") {
          // Monotonic forward pointer guarantees strict O(N) scanning even on adversarial
          // inputs containing hundreds of thousands of unclosed `/Key <` tokens.
          if (nextCloseAngle !== -1 && nextCloseAngle <= p) {
            nextCloseAngle = txt.indexOf(">", p + 1);
          }
          if (nextCloseAngle !== -1 && nextCloseAngle - p <= 2048) {
            val = decodePdfHexMetadata(txt.slice(p + 1, nextCloseAngle));
            keyRe.lastIndex = Math.max(keyRe.lastIndex, nextCloseAngle + 1);
          }
        }
        if (val && !seen.has(val)) {
          seen.add(val);
          out.push(val);
          if (out.length >= limit) return out;
        }
      }
    }
    return out;
  }

  async function inspectPdfBytes(u8Input, fileName) {
    const u8 = u8Input instanceof Uint8Array ? u8Input : new Uint8Array(u8Input || 0);
    const safeName = String(fileName || "document.pdf");

    if (u8.length > MAX_PDF_BYTES) {
      return {
        fileName: safeName,
        engineVersion: ENGINE_VERSION,
        overlayStreams: 0,
        revisionCount: 0,
        findings: [
          {
            severity: "medium",
            title: "File exceeds 50 MB client-side RAM limit",
            detail:
              "For files above 50 MB, inspect locally with a desktop PDF utility or the MIT CLI benchmark to avoid browser tab memory pressure.",
          },
        ],
        extractedTokens: [],
        preview: "",
      };
    }

    const raw = asciiFromBytes(u8);
    const findings = [];
    const extractedTokens = [];

    const headerMatch = raw.slice(0, 1024).match(/%PDF-(\d+\.\d+)/);
    if (!headerMatch) {
      findings.push({
        severity: "high",
        title: "Missing %PDF- header",
        detail: "This file does not start with a standard %PDF-x.y signature within the first 1024 bytes.",
      });
      return {
        fileName: safeName,
        engineVersion: ENGINE_VERSION,
        overlayStreams: 0,
        revisionCount: 0,
        findings,
        extractedTokens,
        preview: "",
      };
    }

    const eofMatches = raw.match(/(?:^|[\r\n])%%EOF(?=\s|$)/g);
    const revisionCount = eofMatches ? eofMatches.length : 0;
    const isEncrypted = /\/Encrypt\b/.test(raw);
    if (isEncrypted) {
      findings.push({
        severity: "medium",
        title: "Encrypted PDF detected",
        detail:
          "Stream objects are encrypted (/Encrypt). Client-side static inspection cannot decrypt protected streams; verify locally after unlocking.",
      });
    }

    const streamScan = await inspectPdfStreams(u8, raw);
    const fontCtx = PdfCMap.buildPdfFontContext(
      streamScan.nonStreamLatin1,
      streamScan.streams,
      streamScan.streamByObj
    );
    let uninspectedStreams = streamScan.uninspectedStreams + (fontCtx.hitCap ? 1 : 0);
    const scanState = { hitCap: false, totalSpans: 0, totalRects: 0 };

    const metadataCorpora = [streamScan.strippedLatin1];
    const objectCorpora = [streamScan.nonStreamLatin1];
    const xmpTextChunks = [];
    const allSpans = [];
    const allStreamDarkRects = [];
    let overlayStreams = 0;

    for (const st of streamScan.streams) {
      if (st.isObjStm) {
        metadataCorpora.push(st.content);
        objectCorpora.push(st.content);
      }
      if (/<x:xmpmeta\b|<rdf:RDF\b/i.test(st.content)) {
        xmpTextChunks.push(st.content);
      }
      if (!st.isObjStm && !PdfCMap.isSafeToSkipBinaryStream(st, fontCtx)) {
        const ft = (st.objKey && fontCtx.streamFontsByObjKey.get(st.objKey)) || fontCtx.globalFonts;
        const { spans, rects } = extractContentSpansAndDarkRects(st.content, scanState, ft);
        for (const sp of spans) {
          sp.text = sp.text.trim();
          if (!sp.text) continue;
          sp.streamIndex = st.index;
          extractedTokens.push(sp.text);
          allSpans.push(sp);
        }
        for (const rc of rects) {
          rc.streamIndex = st.index;
          allStreamDarkRects.push(rc);
        }
        if (spans.length > 0 && rects.length > 0) {
          const { leaked, placeholderOnly } = findOverlappingSpans(spans, rects, scanState, false);
          if (leaked.length > 0) {
            overlayStreams += 1;
            findings.push({
              severity: "high",
              title: "Live text found underneath black-box overlay (Stream #" + st.index + ")",
              detail:
                "Recovered " +
                leaked.length +
                " live text span(s) geometrically inside a dark filled rectangle/polygon: " +
                leaked.slice(0, 4).join(" | "),
            });
          } else if (placeholderOnly) {
            findings.push({
              severity: "info",
              title: "Black redaction box verified (Stream #" + st.index + ")",
              detail:
                "Only literal [REDACTED] placeholder found inside the black rectangle; no live underlying text overlap detected in this stream.",
            });
          }
        }
      }
    }

    // Cross-stream dark overlay check (runs even when an earlier stream already had a local overlay)
    const unreportedSpans = allSpans.filter((sp) => !sp._reported);
    if (unreportedSpans.length > 0 && allStreamDarkRects.length > 0) {
      const { leaked } = findOverlappingSpans(unreportedSpans, allStreamDarkRects, scanState, true);
      if (leaked.length > 0) {
        overlayStreams += 1;
        findings.push({
          severity: "high",
          title: "Live text found underneath cross-stream black-box overlay",
          detail:
            "Recovered " +
            leaked.length +
            " live text span(s) geometrically covered by a dark overlay in another page content stream: " +
            leaked.slice(0, 4).join(" | "),
        });
      }
    }

    // Dark /Square, /Redact, /Highlight, /Ink annotations across object-level PDF + decompressed /ObjStm
    const darkAnnotRects = [];
    for (const txt of objectCorpora) {
      const aRects = extractDarkAnnotationRects(txt, scanState);
      for (const rc of aRects) darkAnnotRects.push(rc);
    }
    if (darkAnnotRects.length > 0 && allSpans.length > 0) {
      const { leaked } = findOverlappingSpans(allSpans, darkAnnotRects, scanState);
      if (leaked.length > 0) {
        overlayStreams += 1;
        findings.push({
          severity: "high",
          title: "Live text found underneath dark PDF annotation overlay (Preview/Reader style)",
          detail:
            "Detected " +
            darkAnnotRects.length +
            " dark /Square|/Redact annotation(s) covering live text: " +
            leaked.slice(0, 4).join(" | "),
        });
      }
    }

    if (scanState.hitCap) {
      uninspectedStreams += 1;
    }

    if (uninspectedStreams > 0 || streamScan.hitBudgetCap) {
      findings.push({
        severity: "medium",
        title: "Uninspected or budget-capped PDF stream(s) detected (" + uninspectedStreams + ")",
        detail:
          "One or more non-image streams used multi-stage/unsupported filters, failed inflation, or exceeded local safety caps (4 MiB/stream, 24 MiB aggregate). Verify locally with a desktop PDF inspector or CLI before external release.",
      });
    }

    // Check CropBox vs MediaBox mismatch and recover exact text positioned outside CropBox
    const mediaBox = parseBoxNumbers(metadataCorpora, "MediaBox");
    const cropBox = parseBoxNumbers(metadataCorpora, "CropBox");
    if (mediaBox && cropBox && mediaBox.some((v, idx) => Math.abs(v - cropBox[idx]) > 0.5)) {
      const [cx1, cy1, cx2, cy2] = cropBox;
      const minX = Math.min(cx1, cx2);
      const maxX = Math.max(cx1, cx2);
      const minY = Math.min(cy1, cy2);
      const maxY = Math.max(cy1, cy2);
      const clippedSpans = allSpans.filter(
        (sp) => sp.x < minX - 2 || sp.x > maxX + 2 || sp.y < minY - 2 || sp.y > maxY + 2
      );
      if (clippedSpans.length > 0) {
        findings.push({
          severity: "high",
          title:
            "Hidden text recovered outside /CropBox viewport (" +
            clippedSpans.length +
            " span" +
            (clippedSpans.length > 1 ? "s" : "") +
            ")",
          detail:
            "CropBox=[" +
            cropBox.join(" ") +
            "] vs MediaBox=[" +
            mediaBox.join(" ") +
            "]. Clipped hidden text still inside stream: " +
            clippedSpans
              .slice(0, 4)
              .map((s) => s.text + " @(" + s.x + "," + s.y + ")")
              .join(" | "),
        });
      } else {
        findings.push({
          severity: "high",
          title: "CropBox differs from MediaBox (potential clipped hidden text)",
          detail:
            "MediaBox=[" +
            mediaBox.join(" ") +
            "] vs CropBox=[" +
            cropBox.join(" ") +
            "]. Text outside CropBox remains embedded in the PDF stream and is recoverable via pdftotext.",
        });
      }
    }

    if (revisionCount > 1) {
      findings.push({
        severity: "medium",
        title: "Multiple incremental %%EOF revisions detected (" + revisionCount + ")",
        detail:
          "This PDF contains " +
          revisionCount +
          " %%EOF markers indicating incremental saves. Earlier revisions may retain pre-redaction text or metadata; rewrite/linearize to a single-revision copy before sharing.",
      });
    }

    // Unflattened annotations (/Contents) and AcroForm field values across raw + /ObjStm
    const annotMatches = extractKeyStringValues(metadataCorpora, "Contents", 20);
    if (annotMatches.length > 0) {
      findings.push({
        severity: "medium",
        title: "Unflattened PDF annotations detected (" + annotMatches.length + ")",
        detail: "Annotation /Contents strings still stored in file: " + annotMatches.slice(0, 3).join(" | "),
      });
    }

    const formValues = [];
    for (const txt of objectCorpora) {
      const formHits = extractBalancedDictsForPattern(txt, /\/FT[ \t\r\n]{0,16}\/Tx\b/g, scanState, 8192);
      for (const { dict } of formHits) {
        const vals = extractKeyStringValues([dict], "V", 4);
        for (const v of vals) {
          if (!formValues.includes(v)) formValues.push(v);
        }
      }
    }
    if (formValues.length > 0) {
      findings.push({
        severity: "medium",
        title: "Unflattened AcroForm text field values (" + formValues.length + ")",
        detail: "Stored /V values: " + formValues.slice(0, 3).join(" | "),
      });
    }

    // Residual /Info & XMP metadata across raw PDF, /ObjStm, and XMP streams
    const metaHits = [];
    for (const key of INFO_KEYS) {
      const vals = extractKeyStringValues(metadataCorpora, key, 2);
      if (vals.length > 0) metaHits.push(key + "=" + vals[0]);
    }
    const xmpCorpus = metadataCorpora.join("\n") + "\n" + xmpTextChunks.join("\n");
    const xmpMatches = Array.from(
      xmpCorpus.matchAll(/<(?:dc:creator|xmp:CreatorTool|pdf:Producer|dc:title|rdf:li)>([^<]{1,160})</gi)
    )
      .map((m) => m[1].trim())
      .filter(Boolean);
    for (const xm of xmpMatches) {
      if (!metaHits.includes("XMP=" + xm)) metaHits.push("XMP=" + xm);
    }
    if (metaHits.length > 0) {
      findings.push({
        severity: "medium",
        title: "Embedded document metadata found (" + metaHits.length + " fields)",
        detail: metaHits.slice(0, 6).join(" · "),
      });
    }

    if (metadataCorpora.some((txt) => /\/OCProperties\b/.test(txt))) {
      findings.push({
        severity: "info",
        title: "Optional Content Groups (/OCProperties) detected",
        detail: "Hidden PDF layers may exist in this file; verify no sensitive text sits on disabled layers.",
      });
    }

    if (findings.length === 0) {
      findings.push({
        severity: "info",
        title: "No obvious fake black-box overlays, CropBox leaks, annotations, or metadata detected",
        detail:
          "Scanned " +
          streamScan.streamCount +
          " PDF stream(s) (CTM-aware + hex Tj/TJ + /ObjStm + %%EOF). Confirm visually and via desktop text-copy if the document is scanned or uses custom font encodings.",
      });
    }

    return {
      fileName: safeName,
      engineVersion: ENGINE_VERSION,
      overlayStreams,
      revisionCount,
      findings,
      extractedTokens,
      preview: extractedTokens.join("\n").slice(0, 2000),
    };
  }

  const PDF_SARIF_RULES = [
    {
      id: "SOPHON-PDF-001",
      name: "PossibleOverlayRedactionLeak",
      shortDescription: { text: "Possible visual black-box overlay over live PDF text" },
      fullDescription: {
        text: "Positioned PDF text spans (literal, hex-encoded, or ISO 32000-1 /ToUnicode CMap) geometrically overlap a dark filled rectangle or dark redaction annotation, or sit clipped outside /CropBox, leaving underlying text recoverable.",
      },
      defaultConfiguration: { level: "error" },
    },
    {
      id: "SOPHON-PDF-002",
      name: "CanaryStringFoundInPdfBytes",
      shortDescription: { text: "Sensitive canary string still present in PDF byte streams" },
      fullDescription: {
        text: "The configured canary text was found in raw or FlateDecode-decompressed PDF streams despite intended redaction.",
      },
      defaultConfiguration: { level: "error" },
    },
    {
      id: "SOPHON-PDF-003",
      name: "ResidualPdfMetadata",
      shortDescription: { text: "Residual DocInfo or XMP metadata present in PDF" },
      fullDescription: {
        text: "The PDF retains /Info dictionary keys (literal or hex UTF-16BE, including inside compressed /ObjStm streams) or embedded XMP metadata packets that may leak internal identities or tooling.",
      },
      defaultConfiguration: { level: "warning" },
    },
    {
      id: "SOPHON-PDF-004",
      name: "IncrementalSaveHistory",
      shortDescription: { text: "Multiple %%EOF markers indicate incremental save history" },
      fullDescription: {
        text: "Incremental updates can retain prior pre-redaction revisions of objects inside the same PDF file.",
      },
      defaultConfiguration: { level: "warning" },
    },
    {
      id: "SOPHON-PDF-005",
      name: "InteractiveAnnotationsOrForms",
      shortDescription: { text: "Unflattened annotations, AcroForm fields, or optional content layers" },
      fullDescription: {
        text: "Annotations, form fields, or optional content groups may preserve hidden review notes or unflattened values.",
      },
      defaultConfiguration: { level: "note" },
    },
    {
      id: "SOPHON-PDF-006",
      name: "StaticAuditCoverageCaveat",
      shortDescription: { text: "Encrypted, non-FlateDecode, invalid, or cap-exceeded PDF content could not be fully audited" },
      fullDescription: {
        text: "Static byte-level auditing cannot inspect encrypted payloads, non-FlateDecode filters, files exceeding static safety caps, invalid PDFs, or rasterized image text without OCR.",
      },
      defaultConfiguration: { level: "note" },
    },
  ];

  function toWellFormedString(value) {
    const str = String(value == null ? "" : value);
    return typeof str.toWellFormed === "function" ? str.toWellFormed() : str;
  }

  function stripSarifInvisible(value, maxCodepoints) {
    const clean = toWellFormedString(value)
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u034F\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF]/g, "")
      .replace(/[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu, "")
      .replace(/[\r\n]+/g, " ")
      .trim();
    if (!maxCodepoints || clean.length <= maxCodepoints) return clean;
    const cps = Array.from(clean);
    return cps.length > maxCodepoints ? cps.slice(0, maxCodepoints).join("") + "..." : clean;
  }

  const PDF_DEF_SCHEME = { https: "hxxps", hxxps: "hxxps", http: "hxxp", hxxp: "hxxp", ftp: "fxp", fxp: "fxp", file: "fxle", fxle: "fxle", ws: "wxs", wxs: "wxs", wss: "wxss", wxss: "wxss", sftp: "sxtp", sxtp: "sxtp", ssh: "sxh", sxh: "sxh", mcp: "mxp", mxp: "mxp" };
  function defangPdfSchemeName(scheme) {
    const low = String(scheme || "").toLowerCase();
    if (low === "unc") return "UNC";
    if (Object.prototype.hasOwnProperty.call(PDF_DEF_SCHEME, low)) return PDF_DEF_SCHEME[low];
    if (low === "file-scheme" || low === "redacted-scheme") return low;
    if ((low.length > 25 && !(low.endsWith("-scheme") && low.length <= 32)) || PDF_SECRET_SCHEME_RE.test(low)) return "redacted-scheme";
    if (low.endsWith("-scheme")) return low;
    const parts = low.split(/([+.-])/);
    const ds = function (seg) {
      if (!seg) return "";
      if (seg === "unc") return "unc";
      if (Object.prototype.hasOwnProperty.call(PDF_DEF_SCHEME, seg)) return PDF_DEF_SCHEME[seg];
      let o = seg.replace(/[aeiou]/g, "x");
      if (o.length >= 2 && o[1] !== "x") o = o[0] + "x" + o.slice(2);
      else if (parts.length === 1 && o.length === 1) o = "x";
      return o;
    };
    return parts.length > 1 ? parts.map(function (p, i) { return i % 2 === 1 ? p : ds(p); }).join("") : ds(low);
  }

  const PDF_OPAQUE_SAFE_SCHEME_RE = /^(?:javascript|vbscript|data|blob|mailto|tel|urn|about|jar|mhtml|ms-[a-z0-9-]{1,20}):$/i;
  const PDF_SAFE_URI_PROTOCOL_RE = /^[a-z][a-z0-9+.-]{0,24}:$/i;
  const PDF_SAFE_IPV6_HOST_RE = /^\[[0-9A-Fa-f:.]{2,45}\]$/;
  const PDF_SAFE_DNS_HOST_CHARS_RE = /^[A-Za-z0-9._-]+$/;
  const PDF_WHATWG_SPECIAL_PROTO_RE = /^(?:https?|wss?|ftp|file):$/i;
  const PDF_BIDI_BLK_RE = /[\u0590-\u08ff\ufbb2-\ufbc1\ufe73\u{10800}-\u{10fff}\u{1e800}-\u{1efff}]/u;
  const PDF_BIDI_NON_RAL_RE =
    /[\p{Mn}\u0606\u0607\u0609\u060a\u060c\u060e\u060f\u0660-\u066c\u06de\u06e9\u06f0-\u06f9\u07f6-\u07f9\u{1091f}\u{10b39}-\u{10b3f}\u{10d30}-\u{10d49}\u{10d6e}\u{10e60}-\u{10e7e}\u{10ed0}-\u{10ed8}\u{1eef0}\u{1eef1}]/u;
  const PDF_BIDI_AN_RE = /[\u0660-\u0669\u066b\u066c\u{10d30}-\u{10d49}\u{10e60}-\u{10e7e}]/u;
  const PDF_BIDI_LM_ON_RE = /[\u02b9\u02ba\u02c6-\u02cf\u02ec\u0374\u2e2f\ua67f\ua717-\ua71f\ua788]/;
  const PDF_BIDI_U14_L_RE = /[\u061d\u0870-\u088e\u0898-\u089f\u08b5\u08c8-\u08d2\u0c3c\u0cbf\u0cc6\u0ece\u1810-\u1819\u1ac1-\u1ace\u1dfa\ufbc2\u{11a07}\u{11a08}\u{11c3f}]/u;

  function isValidPdfPunycodeBidi(body) {
    const d = body.lastIndexOf("-");
    const out = [];
    for (let j = 0; j < d; j += 1) out.push(body.charCodeAt(j));
    let n = 128, i = 0, bias = 72, idx = d > 0 ? d + 1 : 0;
    while (idx < body.length) {
      const oldi = i;
      for (let w = 1, k = 36; ; k += 36) {
        if (idx >= body.length) return false;
        const c = body.charCodeAt(idx++);
        const dig = c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : -1;
        if (dig < 0 || dig > Math.floor((0x7fffffff - i) / w)) return false;
        i += dig * w;
        const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
        if (dig < t) break;
        w *= 36 - t;
      }
      let dt = oldi === 0 ? Math.floor((i - oldi) / 700) : (i - oldi) >> 1;
      dt += Math.floor(dt / (out.length + 1));
      let k2 = 0;
      while (dt > 455) { dt = Math.floor(dt / 35); k2 += 36; }
      bias = k2 + Math.floor((36 * dt) / (dt + 38));
      n += Math.floor(i / (out.length + 1));
      if (n > 0x10ffff) return false;
      i %= out.length + 1;
      out.splice(i++, 0, n);
    }
    if (!out.length) return false;
    let hasBidi = false, hasEn = false, hasAn = false, hasL = false, hasU14Rtl = false;
    for (let k = 0; k < out.length; k += 1) {
      const cp = out[k];
      const ch = String.fromCodePoint(cp);
      const inBlk = PDF_BIDI_BLK_RE.test(ch);
      const isAn = inBlk && PDF_BIDI_AN_RE.test(ch);
      const isU14 = PDF_BIDI_U14_L_RE.test(ch);
      const isRal = inBlk && !isU14 && !PDF_BIDI_NON_RAL_RE.test(ch);
      if (isRal || isAn) hasBidi = true;
      if ((cp >= 0x10f70 && cp <= 0x10f81) || (cp >= 0x10f86 && cp <= 0x10f89)) hasU14Rtl = true;
      if (isAn) hasAn = true;
      if ((cp >= 48 && cp <= 57) || (cp >= 0x6f0 && cp <= 0x6f9) || (cp >= 0x102e1 && cp <= 0x102fb)) hasEn = true;
      if (isU14 || (!inBlk && /[\p{L}\p{Mc}]/u.test(ch) && !PDF_BIDI_LM_ON_RE.test(ch))) hasL = true;
    }
    if (!hasBidi) return true;
    if (hasL || (hasEn && hasAn)) return false;
    const c0 = String.fromCodePoint(out[0]);
    if (!(PDF_BIDI_BLK_RE.test(c0) && !PDF_BIDI_NON_RAL_RE.test(c0))) return false;
    let e = out.length - 1;
    while (e >= 0) {
      const ch = String.fromCodePoint(out[e]);
      if (!/[\p{Mn}\p{Me}]/u.test(ch) || PDF_BIDI_U14_L_RE.test(ch)) break;
      e -= 1;
    }
    if (e < 0) return false;
    const ec = out[e], ce = String.fromCodePoint(ec);
    if (
      !(
        (PDF_BIDI_BLK_RE.test(ce) && !PDF_BIDI_NON_RAL_RE.test(ce)) ||
        PDF_BIDI_AN_RE.test(ce) ||
        (ec >= 48 && ec <= 57) ||
        (ec >= 0x6f0 && ec <= 0x6f9) ||
        (ec >= 0x102e1 && ec <= 0x102fb)
      )
    ) {
      return false;
    }
    if (hasU14Rtl) {
      const u = [];
      for (let k = 0; k < out.length; k += 1) {
        const cp = out[k];
        if (cp === 0x200c || cp === 0x200d || cp === 0x2d || (cp >= 0x10f70 && cp <= 0x10f89)) continue;
        const ch = String.fromCodePoint(cp);
        if (/[\p{Mn}\p{Me}]/u.test(ch) && !PDF_BIDI_U14_L_RE.test(ch)) continue;
        if (!u.includes(ch)) u.push(ch);
      }
      const pfx = hasAn ? "\u0627\u0660" : "\u0627";
      for (let k = 0; k < u.length; k += 8) {
        try {
          new URL("https://" + pfx + u.slice(k, k + 8).join("") + "\u0627.com/");
        } catch {
          return false;
        }
      }
    }
    return true;
  }

  const PDF_BARE_JWT_HOST_RE = /(?:^|\.)eyj[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}/i;
  const PDF_SECRET_HOST_PREFIX_RE =
    /^(?:sk-|gh[pousr]_|github_pat_|(?:akia|asia)[a-z0-9]{16}(?=$|-)|xox[abceprs]-|aiza[a-z0-9_-]{16,}|glpat-|npm_|pypi-|hf_|r8_|sq0[a-z]{3}-|pk_(?:live|test)_|rk_(?:live|test)_)|-(?:sk-(?:proj-|ant-|svcacct-|live|test|[a-z0-9]{16,})|(?:akia|asia)[a-z0-9]{16}(?=$|-)|xox[abceprs]-|aiza[a-z0-9_-]{16,}|glpat-)/i;
  const PDF_SECRET_SCHEME_RE =
    /(?:^|[+_.-])(?:sk-(?:proj-|ant-|svcacct-|live|test|[a-z0-9]{10,64})|gh[pousr]_[a-z0-9_]{12,64}|github_pat_[a-z0-9_]{12,96}|xox[abceprs]-|glpat-|sq0[a-z]{3}-|aiza[a-z0-9_-]{12,64}|eyj[a-z0-9_-]{8,128}\.eyj)|(?:^|[^a-z0-9])(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?![a-z0-9])|(?:akia[a-z0-9]{16}|asia(?=[a-z0-9]{0,15}[0-9])[a-z0-9]{16})(?=https?|wss?|ftp|sftp|ssh|mcp|file|-scheme|$)/i;
  function splitPdfSch(raw) {
    if (PDF_SECRET_SCHEME_RE.test(raw)) return ["", raw, 1];
    let k = raw.lastIndexOf("_") + 1;
    while (k < raw.length && /[0-9+.-]/.test(raw[k])) k += 1;
    return raw.length - k >= 2 && /[A-Za-z]/.test(raw[k]) ? [raw.slice(0, k), raw.slice(k), 0] : null;
  }
  function pdfQStartAt(s, p, uS, l = s.length) {
    const oq = s[p];
    if (p >= l || (oq !== "'" && oq !== '"')) return -1;
    let q = p;
    while (q < l && (s[q] === "'" || s[q] === '"')) q += 1;
    const c0 = s[q];
    if (q >= l || c0 === " " || ",;)]}!?>".includes(c0)) return -1;
    if (c0 === "<" && uS > 0 && s[uS - 1] === oq && q === p + 1) return -1;
    if ((c0 === ":" || c0 === ".") && (q + 1 >= l || ' "\'<>.,;)]}!?'.includes(s[q + 1]))) return -1;
    return q;
  }
  function pdfQEndAt(s, a, uS, qc) {
    const qs = pdfQStartAt(s, a, uS);
    if (qs < 0) return -1;
    if (qs >= qc.e) {
      let q = qs;
      while (q < s.length && !' <>'.includes(s[q])) q += 1;
      qc.e = q;
      qc.a = rfindPdfSarifAt(s, qs, q);
      qc.d = {};
    }
    let qe = qs;
    while (qe < qc.e && s[qe] !== "'" && s[qe] !== '"') qe += 1;
    qe = splitPdfSarifBalancedEnd(s, qs, qe, Math.min(qc.a, qe - 1), null);
    if (qe <= qs) return -1;
    let cq = qe;
    while (cq < qc.e && (s[cq] === "'" || s[cq] === '"')) cq += 1;
    if (cq > qe && cq < qc.e && hasPdfCmPg(s, cq, qc.e, qc.d, 1)) {
      const x = splitPdfSarifBalancedEnd(s, cq, qc.e, qc.a, null);
      if (x > cq) qe = x;
    } else if (cq > qe && !(uS > 0 && s[uS - 1] === s[a])) {
      qe = cq;
    }
    return qe;
  }
  function pdfQHasPath(r, b) {
    if (r.includes("@") || r.includes("/") || (b && r.includes("\\"))) return true;
    const i = r.indexOf(":");
    const t = i >= 0 ? r.slice(i + 1).replace(/['"]+$/, "") : "";
    return Boolean(t && !/^\d{1,5}$/.test(t));
  }
  function isPdfCmGt(s, g, f) {
    let k = g - (g > f && s[g - 1] === "!" ? 1 : 0);
    let d = 0;
    while (k > f && s[k - 1] === "-") { k -= 1; d += 1; }
    return d >= 2;
  }
  function hasPdfCmPg(s, p, lim, fb, at) {
    let q = p;
    if (q < lim && ")]}".includes(s[q])) {
      if (q < (fb.co || 0)) return true;
      if (q < (fb.cl || 0)) return false;
      while (q < lim && ")]}".includes(s[q])) q += 1;
      if (q >= lim) { if (q > (fb.cl || 0)) fb.cl = q; return false; }
    }
    const c = s[q];
    if (q < lim && (at ? "-|~" : "-|").includes(c)) {
      const okK = c + "o";
      if (q < (fb[okK] || 0)) { if (q > p && q > (fb.co || 0)) fb.co = q; return true; }
      if (q >= (fb[c] || 0)) {
        let k = q;
        while (k < lim && s[k] === c) k += 1;
        const rE = k;
        let ok = false;
        if (c === "~") {
          ok = rE - q >= 2;
        } else if (c === "|" || rE - q >= 2) {
          if (c === "-" && k < lim && s[k] === "!") k += 1;
          if (k < lim && (s[k] === ">" || s[k] === "~")) {
            while (k < lim && (s[k] === ">" || s[k] === "~")) k += 1;
            ok = true;
          }
        }
        if (ok && k < lim && !PDF_SARIF_AFTER_DELIM_SCHEME_RE.test(s.slice(k, Math.min(lim, k + 13)))) {
          const cap = c === "|" ? rE : rE - 1;
          if (cap > (fb[okK] || 0)) fb[okK] = cap;
          if (q > p && q > (fb.co || 0)) fb.co = q;
          return true;
        }
        if (k > (fb[c] || 0)) fb[c] = k;
      }
    }
    if (q > p && q > (fb.cl || 0)) fb.cl = q;
    return false;
  }

  function classifyPdfRedactedHost(host, checkBidi = true) {
    if (!host) return "invalid";
    if (host.startsWith("[")) return PDF_SAFE_IPV6_HOST_RE.test(host) ? "ok" : "invalid";
    if (!PDF_SAFE_DNS_HOST_CHARS_RE.test(host)) return "invalid";
    const labels = host.split(".");
    for (let i = 0; i < labels.length; i += 1) {
      const lbl = labels[i];
      if (lbl.startsWith("xn--")) {
        if (lbl.length <= 4 || lbl.endsWith("-")) return "invalid";
        if (checkBidi && !isValidPdfPunycodeBidi(lbl.slice(4))) return "invalid";
      }
    }
    if (host.length > 253 || PDF_BARE_JWT_HOST_RE.test(host)) return "oversized";
    for (let i = 0; i < labels.length; i += 1) {
      const lbl = labels[i];
      if (lbl.length > 63 || PDF_SECRET_HOST_PREFIX_RE.test(lbl) || (lbl.includes("_") && lbl !== "sophon_untrusted_document" && lbl !== "_fence_")) return "oversized";
    }
    return "ok";
  }

  function redactPdfSarifTarget(raw) {
    const s = stripSarifInvisible(raw, 0);
    if (!s) return "[redacted]";
    if (s === "[redacted]" || s === "[redacted-target]") return s;
    const cm = /^([A-Za-z][A-Za-z0-9+.-]{0,24}):\/\/\[redacted\]$/i.exec(s);
    if (cm) {
      if (/^unc$/i.test(cm[1])) return "UNC://[redacted]";
      const ls = cm[1].toLowerCase();
      return PDF_SAFE_URI_PROTOCOL_RE.test(ls + ":") && !PDF_SECRET_SCHEME_RE.test(ls) ? ls + "://[redacted]" : "[redacted-target]";
    }
    if (s.startsWith("\\\\") || s.startsWith("//")) return "UNC://[redacted]";
    const norm = /^(?:https?|wss?|ftp|sftp|ssh|mcp|file):/i.test(s)
      ? s.replace(/\\/g, "/").replace(/^([A-Za-z][A-Za-z0-9+.-]{1,24}):\/*/, "$1://")
      : /^[A-Za-z][A-Za-z0-9+.-]{1,24}:[\\/]{2,}/i.test(s)
        ? s.replace(/\\/g, "/").replace(/^([A-Za-z][A-Za-z0-9+.-]{1,24}):\/+/, "$1://")
        : s;
    if (/^file:/i.test(norm)) return "file://[redacted]";
    if (/^data:/i.test(norm)) return "data:[redacted]";
    let parseNorm = norm;
    const schSep = norm.indexOf("://");
    if (schSep > 0) {
      const authStart = schSep + 3;
      let authEnd = norm.length;
      for (let i = authStart; i < norm.length; i += 1) {
        const ch = norm[i];
        if (ch === "/" || ch === "?" || ch === "#") {
          authEnd = i;
          break;
        }
      }
      const lastAt = norm.lastIndexOf("@", authEnd - 1);
      const hostStart = lastAt >= authStart ? lastAt + 1 : authStart;
      let hostPortRaw = norm.slice(hostStart, authEnd);
      if (!hostPortRaw || /[^\x21-\x7e]|%/.test(hostPortRaw)) return "[redacted-target]";
      if (hostPortRaw.endsWith(":") && (!hostPortRaw.startsWith("[") || hostPortRaw.endsWith("]:"))) {
        hostPortRaw = hostPortRaw.slice(0, -1);
      }
      if (!hostPortRaw || hostPortRaw.startsWith(":")) return "[redacted-target]";
      parseNorm = norm.slice(0, authStart) + hostPortRaw + norm.slice(authEnd);
    }
    try {
      const u = new URL(parseNorm);
      if (u.protocol && u.hostname) {
        if (!PDF_SAFE_URI_PROTOCOL_RE.test(u.protocol) || PDF_SECRET_SCHEME_RE.test(u.protocol.slice(0, -1))) return "[redacted-target]";
        const hostLower = u.hostname.toLowerCase();
        const hc = classifyPdfRedactedHost(hostLower, PDF_WHATWG_SPECIAL_PROTO_RE.test(u.protocol));
        if (hc === "invalid") return "[redacted-target]";
        if (hc === "oversized") return u.protocol + "//[redacted]";
        const safeHost = hostLower.replace(/SOPHON_UNTRUSTED_DOCUMENT/gi, "_fence_");
        return u.protocol + "//" + safeHost + (u.port ? ":" + u.port : "");
      }
      if (u.protocol && PDF_OPAQUE_SAFE_SCHEME_RE.test(u.protocol)) return u.protocol + "[redacted]";
    } catch {}
    return "[redacted-target]";
  }

  const PDF_SARIF_STOP_RE = /[\s"'<>]/g;
  const PDF_SARIF_AFTER_DELIM_SCHEME_RE = /^[,;]?(?:https?|wss?|ftp|sftp|ssh|mcp|file|mailto):/i;
  const PDF_SARIF_PLAIN_HOST_RE = /^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}|(?:\d{1,3}\.){3}\d{1,3}|localhost|\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,44}\])(?::\d{1,5})?$/i;
  const PDF_SARIF_ALREADY_DEF_PREFIX_RE = /(?:^|[^A-Za-z0-9])(?:hxxps?|wxss?|fxp|fxle|sxtp|sxh|mxp|UNC|redacted-scheme|[a-z][a-z0-9+.-]{0,24}-scheme):\/\/$/i;
  const PDF_SARIF_OUTER_URL_RE =
    /(?:(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):[\\/]{2,}|(?<![A-Za-z])(?:(?:https?|wss?|ftp|sftp|ssh|mcp|file):[\\/]*|(?:javascript|vbscript|data|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:))|(?<![A-Za-z0-9/\\])[\\/]{2,})/gi;
  const PDF_SARIF_INNER_ANGLE_URL_RE =
    /^(?:<*(?:(?:!--|--)\|*|\|+))?(?:\/\/|\\\\|(?:https?|wss?|ftp|sftp|ssh|mcp|file):[\\/]|(?:javascript|vbscript|data|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:)|[A-Za-z][A-Za-z0-9+.-]+:[\\/]{2})/i;
  const PDF_SARIF_SAFE_HTML_RE = /^(?:<(?:br|hr)\s*\/?>|<\/(?:p|div|span|a|td|th|li|code|pre|h[1-6])>)/i;
  const PDF_SARIF_CHAIN_CC_RE = /^(\d{1,5}|\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\])(?=[<>])/i;
  const PDF_SARIF_TRUNC_SCHEME_RE = /(?<![A-Za-z])(?:(?:https?|wss?|ftp|sftp|ssh|mcp|file|javascript|vbscript|data|blob):|[A-Za-z][A-Za-z0-9+.-]+:\/\/)/i;
  const PDF_SARIF_DATA_SCH_RE = /^(?:data|javascript|vbscript|blob)(?:&#0*58;?|&#x0*3a;?|&colon;|:)$/i;
  const PDF_INNER_SCHEME_RE = /^(?:(?:https?|wss?|ftp|sftp|ssh|mcp|file):|[A-Za-z][A-Za-z0-9+.-]+:[\\/]{2,})/i;

  function isPdfSarifAtHostStart(s, idx, stop) {
    if (idx >= stop) return false;
    const ch = s[idx];
    const cp = ch.charCodeAt(0);
    if ((cp >= 48 && cp <= 57) || (cp >= 65 && cp <= 90) || (cp >= 97 && cp <= 122) || cp === 95) return true;
    if (ch === "%") return idx + 2 < stop && /[0-9A-Fa-f]{2}/.test(s.slice(idx + 1, idx + 3));
    if (ch === "[") return idx + 1 < stop && /[0-9A-Fa-f:]/.test(s[idx + 1]);
    if (ch === "/" || ch === "\\" || ((ch === "?" || ch === "#") && idx + 1 < stop) || (ch === ":" && idx + 1 < stop && s[idx + 1] >= "0" && s[idx + 1] <= "9")) return true;
    return cp >= 0xa0 && !/\s/.test(ch);
  }

  const PDF_SARIF_EMAIL_DOM_RE = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
  const PDF_SARIF_AT_HOST_PREFIX_RE =
    /^(?:\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,44}(?:%[A-Za-z0-9._~-]{1,32})?\](?::\d{1,16})?|(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9_\p{L}\p{M}\p{N}])(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9_.\-\p{L}\p{M}\p{N}]){0,252}(?::\d{1,16})?)/u;

  function scanPdfSarifAuthAt(s, f, stop, memo) {
    if (PDF_SARIF_AFTER_DELIM_SCHEME_RE.test(s.slice(f, Math.min(stop, f + 12)))) return -1;
    if (memo && memo.s !== -1 && memo.s <= f && f < memo.e && memo.e <= stop) return memo.p >= f ? memo.p : -1;
    let last = -1, lc = -1, ca = -1, ne = -1, bd = 0, k = f;
    for (; k < stop; k += 1) {
      const ck = s[k];
      if ("/\\?".includes(ck) || (ck === "]" && k + 1 < stop && s[k + 1] === "(")) break;
      if (ck === "#") { if (!bd && last >= f) break; continue; }
      if (last >= f && ",;()[]{}|".includes(ck) && k + 1 < stop && s[k + 1] !== "," && s[k + 1] !== ";" && (PDF_SARIF_AFTER_DELIM_SCHEME_RE.test(s.slice(k + 1, Math.min(stop, k + 13))) || PDF_INNER_SCHEME_RE.test(s.slice(k + 1, Math.min(stop, k + 70))))) break;
      if (ck === "[") bd += 1;
      else if (ck === "]") { if (bd > 0) bd -= 1; }
      else if (ck === ":") lc = k;
      else if (ck === "@" && isPdfSarifAtHostStart(s, k + 1, stop)) {
        last = k; ca = lc;
        const hm = PDF_SARIF_AT_HOST_PREFIX_RE.exec(s.slice(k + 1, Math.min(stop, k + 781)));
        if (hm) {
          const h = hm[0], cd = h.endsWith(".") ? h.slice(0, -1) : h, he = k + 1 + h.length;
          const truncOk = he < stop && s[he] === "\u2026" && /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/.test(h) && /[A-Za-z]/.test(h) && !/\.\.|[A-Za-z0-9-]{64}|^0x[0-9a-f]+$/i.test(h);
          if (!truncOk && (h[0] === "[" || (!PDF_SARIF_EMAIL_DOM_RE.test(cd) && (/[^\x00-\x7f]/.test(h) || h.length >= 2)))) ne = k;
        }
      }
    }
    if (memo) { memo.s = f; memo.e = k; memo.p = last; memo.c = ca; memo.t = k < stop && ("/\\".includes(s[k]) || ("?#".includes(s[k]) && k + 1 < stop)); memo.n = ne; }
    return last;
  }

  function isPdfAlphaSchPfx(s, idx) {
    if (idx <= 0 || s[idx - 1] < "0" || s[idx - 1] > "9") return false;
    let k = idx - 1;
    while (k >= 0 && /[A-Za-z0-9+.-]/.test(s[k])) k -= 1;
    return /[A-Za-z]/.test(s[k + 1] || "");
  }

  function rfindPdfSarifAt(s, start, end) {
    for (let k = end - 1; k >= start; k -= 1) if (s.charCodeAt(k) === 64) return k;
    return -1;
  }

  function pdfSarifDefLen(s, i) {
    if (s[i] !== "[") return 0;
    if (s.startsWith("[DEFANGED_DELIMITER]", i)) return 20;
    if (s.startsWith("[img:DEFANGED_DELIMITER]", i)) return 24;
    return 0;
  }

  function pdfSarifIsPathCh(s, p, l) {
    return p < l && ("/\\".includes(s[p]) || ("?#".includes(s[p]) && p + 1 < l));
  }

  function pdfSarifSkipCloserChainEnd(s, p, l, fb, aT = 0, aP = 0) {
    if (fb) {
      if (fb.fl !== l || fb.fp !== aP) { fb.f = -1; fb.fl = l; fb.fp = aP; }
      if (p < fb.f) return -1;
    }
    while (p < l) {
      const pr = p;
      while (p < l && (")]|}".includes(s[p]) || (aT && s[p] === "~") || (aP && ",;.!".includes(s[p])))) {
        if (s[p] === "]" && p + 1 < l && s[p + 1] === "(") { if (fb && p > fb.f) fb.f = p; return -1; }
        p += 1;
      }
      const dl = pdfSarifDefLen(s, p);
      if (dl) { p += dl; continue; }
      if (p < l && s[p] === ">") { while (p < l && s[p] === ">") p += 1; continue; }
      if (p < l && s[p] === "<") {
        let g = p + 1;
        while (g < l && !'><"\'/\\?#'.includes(s[g])) g += 1;
        if (g < l && s[g] === ">") { p = g + 1; continue; }
        if (g < l && s[g] === "<") {
          let cm = fb && fb.cm;
          if (!fb || !cm || fb.cl !== l || p < fb.cb) {
            const b = fb && fb.b !== undefined && fb.b <= p ? fb.b : p;
            cm = new Map();
            const st = [];
            for (let q = b; q < l; q += 1) {
              const c = s[q];
              if ('"\'/\\?#'.includes(c)) st.length = 0;
              else if (c === "<") st.push(q);
              else if (c === ">" && st.length) cm.set(st.pop(), q + 1);
            }
            if (fb) { fb.cm = cm; fb.cl = l; fb.cb = b; }
          }
          const ca = cm.get(p);
          if (ca !== undefined) { p = ca; continue; }
        }
        if (fb && p > fb.f) fb.f = p;
        return -1;
      }
      if (p === pr) break;
    }
    if (pdfSarifIsPathCh(s, p, l)) return p;
    if (fb && p > fb.f) fb.f = p;
    return -1;
  }

  function pdfSarifPipeGtTailEnd(s, afterGt, lim, fb) {
    return pdfSarifSkipCloserChainEnd(s, afterGt, lim, fb, 1);
  }

  function pdfSarifPipeGtPathEndCached(s, pipeIdx, lim, fb) {
    if (fb.pfl !== lim) { fb.pf = -1; fb.pfl = lim; }
    if (pipeIdx < fb.pf) return -1;
    let k = pipeIdx;
    while (k < lim && s[k] === "|") k += 1;
    if (k >= lim || s[k] !== ">") { if (k > fb.pf) fb.pf = k; return -1; }
    while (k < lim && s[k] === ">") k += 1;
    const r = pdfSarifSkipCloserChainEnd(s, k, lim, fb, 1);
    if (r === -1 && fb.f > fb.pf) fb.pf = fb.f;
    return r;
  }

  function pdfSarifEmptyAuthEnd(s, start, lim, fb) {
    if (start <= 0 || !"/\\".includes(s[start - 1])) return -1;
    const pt = pdfSarifSkipCloserChainEnd(s, start, lim, fb, 1);
    return pt > start ? pt : -1;
  }

  function pdfSarifChkMisP(s, nc, l, fb, tf) {
    let pk = nc;
    while (pk < l && ",;.!".includes(s[pk])) pk += 1;
    if (pk >= l) return false;
    const c = s[pk];
    if ("/\\".includes(c) || ("?#".includes(c) && pk + 1 < l && !'"\''.includes(s[pk + 1]))) return true;
    if (c === "|" && pdfSarifPipeGtPathEndCached(s, pk, l, fb) !== -1) return true;
    if ((c === "<" || c === ">" || pdfSarifDefLen(s, pk)) && pdfSarifSkipCloserChainEnd(s, pk, l, fb, 1) !== -1) return true;
    if (tf && c === "~" && pk >= tf.f) {
      let tk = pk;
      while (tk < l && !'"\'/\\?#'.includes(s[tk])) tk += 1;
      if (tk > pk && s[tk - 1] === "~" && tk < l && ("/\\".includes(s[tk]) || ("?#".includes(s[tk]) && tk + 1 < l && !'"\''.includes(s[tk + 1])))) return true;
      if (tk > tf.f) tf.f = tk;
    }
    return false;
  }

  function neutralizePdfSarifAngles(s) {
    if (!s.includes("<") && !s.includes(">")) return s;
    let out = "", cur = 0, i = 0, nuS = -2, nuE = -2, nLt = -2, nGt = -2;
    const n = s.length, memo = { s: -1, e: -1, p: -1, c: -1, t: false, n: -1 };
    while (i < n) {
      while (i < n && s[i] === " ") i += 1;
      const rS = i;
      while (i < n && s[i] !== " ") i += 1;
      const rE = i;
      if (rE - rS < 4) continue;
      let lE = rS;
      while (lE < rE && s[lE] === "<") lE += 1;
      let uS = rS, oS = -1, oE = -2, oLt = false, oCP = rS, oInA = true, oCl = false, ob = 0, op = 0, oc = 0, oHs = rS, oHd = false, oFc = -1, oAt = false, oCo = -1, oDo = -1, oNc = -1, oPm = -1, oPo = false, oEA = -2, rAt = -2, rNAt = -2, rNOc = -2, rPc = -2;
      const pFb = { f: -1, b: rS };
      memo.s = -1;
      const cont = function (p) { return scanPdfSarifAuthAt(s, p, rE, memo) >= p && (memo.c >= p || memo.t || memo.n >= p); };
      const seekUrl = function (from) {
        if (nuS !== -1 && nuS < from) {
          PDF_SARIF_OUTER_URL_RE.lastIndex = from;
          let um, ns = -1;
          while ((um = PDF_SARIF_OUTER_URL_RE.exec(s)) !== null) {
            if (um[1]) {
              const sp = splitPdfSch(um[1]);
              if (!sp) { PDF_SARIF_OUTER_URL_RE.lastIndex = um.index + um[1].length + 1; continue; }
              ns = um.index + sp[0].length;
              break;
            }
            if (PDF_SARIF_DATA_SCH_RE.test(um[0]) && isPdfAlphaSchPfx(s, um.index)) continue;
            ns = um.index;
            break;
          }
          nuS = um ? ns : -1;
          nuE = um ? um.index + um[0].length : -1;
        }
      };
      const initO = function (a, b) {
        oS = a; oE = b; oLt = a > rS && s[a - 1] === "<";
        oCP = b; oInA = !PDF_SARIF_DATA_SCH_RE.test(s.slice(a, b)); oCl = false; ob = op = oc = 0; oHs = b; oHd = false; oAt = false; oFc = oCo = oDo = oNc = oPm = oUpc = oUpcE = oCmtE = -1; oPo = false; oEA = -2;
      };
      const gEA = function () { return oEA === -2 ? (oEA = pdfSarifEmptyAuthEnd(s, oE, rE, pFb)) : oEA; };
      const oDone = function (k) { return !oHd && k > oHs && k - oHs <= 260 && PDF_SARIF_PLAIN_HOST_RE.test(s.slice(oHs, k)); };
      const oOrph = function (k) { if (k < oCo) return true; if (!oInA || oFc === -1 || oDone(k) || (!oHd && oFc > oHs && oFc - oHs <= 63 && k - oFc <= 6 && /^[0-9]{1,5}$/.test(s.slice(oFc + 1, k)) && /^[A-Za-z0-9-]+$/.test(s.slice(oHs, oFc)))) return false; const e = pdfSarifSkipCloserChainEnd(s, k, rE, pFb, 1, 1); if (e !== -1) { oCo = e; return true; } return false; };
      const oMis = function (k) {
        if (!(ob || op || oc) || k + 1 >= rE) return false;
        if (oNc <= k) { oNc = k + 1; while (oNc < rE && ")]}".includes(s[oNc])) oNc += 1; }
        if (oNc >= rE) return false;
        const nc = s[oNc];
        if (nc === "?") return oNc + 1 < rE && !'"\''.includes(s[oNc + 1]);
        if (nc === "|") return pdfSarifPipeGtPathEndCached(s, oNc, rE, pFb) !== -1;
        if (nc === "<" || nc === ">") return pdfSarifSkipCloserChainEnd(s, oNc, rE, pFb, 1) !== -1;
        if (",;.!".includes(nc)) { if (oPm !== oNc) { oPm = oNc; oPo = pdfSarifChkMisP(s, oNc, rE, pFb, null); } return oPo; }
        return !'"\''.includes(nc) && !PDF_SARIF_AFTER_DELIM_SCHEME_RE.test(s.slice(oNc, Math.min(rE, oNc + 13)));
      };
      let oPe = -1, oUpc = -1, oUpcE = -1, oCmtE = -1;
      const oDf = {};
      const oOrphOk = function (k) {
        return oAt || (oInA && oFc >= 0 && !oDone(k) && !(!oHd && oFc > oHs && oFc - oHs <= 63 && k - oFc <= 6 && /^[0-9]{1,5}$/.test(s.slice(oFc + 1, k)) && /^[A-Za-z0-9-]+$/.test(s.slice(oHs, oFc))));
      };
      const oCmt = function (k) {
        if (k < oUpcE || k < oCmtE) return true;
        if (k + 1 < (oDf.cl || 0)) return false;
        let pk = k + 1;
        while (pk < rE && ")]}".includes(s[pk])) pk += 1;
        const np = pk < rE && s[pk] === "|";
        if (!(oOrphOk(k) || (np && !oInA)) || !hasPdfCmPg(s, pk, rE, oDf, 0)) {
          if (pk > k + 1 && pk > (oDf.cl || 0)) oDf.cl = pk;
          return false;
        }
        if (np) { oUpc = k; oUpcE = pk; }
        else if (pk > oCmtE) oCmtE = pk;
        return true;
      };
      const oPg = function (k) {
        if (oInA && !oOrphOk(k)) return false;
        if (k >= oPe) { let p = k; while (p < rE && s[p] === "|") p += 1; oPe = p; }
        return oPe < rE && s[oPe] === ">" && oPe + 1 < rE && !PDF_SARIF_AFTER_DELIM_SCHEME_RE.test(s.slice(oPe + 1, Math.min(rE, oPe + 14)));
      };
      const advClose = function (lim) {
        while (oCP < lim && !oCl) {
          const ch = s[oCP];
          if (ch === '"' || ch === "'") {
            if (oCP === oE) { const qk = pdfQStartAt(s, oCP, oS, rE); if (qk > oCP) { oCP = qk; oHd = true; continue; } }
            else if (hasPdfCmPg(s, oCP + 1, rE, oDf, 0)) { oHd = true; oCP += 1; continue; }
            oCl = true; break;
          }
          if (oInA) {
            if (ch === "@") { oHs = oCP + 1; oHd = false; oFc = -1; oAt = true; }
            else if (ch === ":") { if (oFc === -1) oFc = oCP; }
            else if ("/\\?".includes(ch)) { if (oOrphOk(oCP)) oAt = true; oInA = false; }
            else if (ch === "#" && !ob) {
              if (rAt === -2) rAt = rfindPdfSarifAt(s, rS, rE);
              if (oCP >= gEA() && (rAt <= oCP || (oDone(oCP) && !cont(oCP + 1)))) { if (oOrphOk(oCP)) oAt = true; oInA = false; }
              else oHd = true;
            }
          }
          const dl = pdfSarifDefLen(s, oCP);
          if (dl) { const te = oCP + dl; if (te >= oDo) { const ek = pdfSarifSkipCloserChainEnd(s, te, rE, pFb, 1); if (ek > oDo) oDo = ek; } oCP = te; oHd = true; continue; }
          if (ch === "[") ob += 1;
          else if (ch === "(") op += 1;
          else if (ch === "{") oc += 1;
          else if (ch === "]" && ob > 0) ob -= 1;
          else if (ch === ")" && op > 0) op -= 1;
          else if (ch === "}" && oc > 0) oc -= 1;
          else if (ch === "]" || ch === ")" || ch === "}" || (ch === "|" && !ob && !op && !oc)) {
            const isMd = ch === "]" && oCP + 1 < rE && s[oCP + 1] === "(";
            if (ch === "|" && (pdfSarifPipeGtPathEndCached(s, oCP, rE, pFb) !== -1 || oPg(oCP))) { oHd = true; oCP += 1; continue; }
            if (!isMd && (oCP < oDo || (oInA && oCP < gEA()) || (ch !== "|" && (oMis(oCP) || oOrph(oCP) || oCmt(oCP))))) { oHd = true; oCP += 1; continue; }
            if (rAt === -2) rAt = rfindPdfSarifAt(s, rS, rE);
            if (!oInA || rAt <= oCP || isMd || (oDone(oCP) && !cont(oCP + 1))) { oCl = true; break; }
            oHd = true;
          }
          oCP += 1;
        }
      };
      const ensureUrl = function (tIdx) {
        if (oE === -2) {
          seekUrl(uS);
          if (nuS !== -1 && nuE <= rE) initO(nuS, nuE); else oE = -1;
        }
        while (oE !== -1 && oE <= tIdx) {
          seekUrl(oCP);
          advClose(nuS !== -1 && nuS < tIdx ? nuS : tIdx);
          if (oCl) {
            seekUrl(oCP + 1);
            if (nuS !== -1 && nuE <= tIdx) { initO(nuS, nuE); continue; }
            break;
          }
          if (nuS !== -1 && nuS < tIdx) {
            if (oInA && nuE <= tIdx) { initO(nuS, nuE); continue; }
            seekUrl(nuE);
            advClose(tIdx);
            if (oCl) continue;
          }
          break;
        }
      };
      let pos = Math.max(rS + 1, lE);
      const isInAng = (a, b) => {
        if (PDF_SARIF_INNER_ANGLE_URL_RE.test(s.slice(a, Math.min(b, a + 70)))) return true;
        if (a + 70 >= b) return false;
        let p = a;
        while (p < b && s[p] === "<") p += 1;
        if (s.startsWith("!--", p)) p += 3;
        else if (s.startsWith("--", p)) p += 2;
        while (p < b && s[p] === "|") p += 1;
        if (p >= b) return false;
        if (PDF_SARIF_INNER_ANGLE_URL_RE.test(s.slice(p, Math.min(b, p + 70)))) return true;
        if (!/[A-Za-z]/.test(s[p])) return false;
        let q = p + 1;
        while (q < b && /[A-Za-z0-9+.-]/.test(s[q])) q += 1;
        return q > p + 1 && q + 2 < b && s[q] === ":" && "/\\".includes(s[q + 1]) && "/\\".includes(s[q + 2]);
      };
      const RE_CT = /^(?:\(\/?_INST_\)|\(\(\/?_SYS_\)\)|\[DEFANGED_DELIMITER\]|\[defanged-uri:[a-z0-9+.-]+\]|[\[(<]\s*(?:\/\s*)?INST\s*[\])>]|<{2,}\s*(?:\/\s*)?SYS\s*>{2,})/i;
      const RE_DE = /^(?:\d{1,5}(?:[)\]}|<>"']|$)|\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\](?:[)\]}|<>"']|$))/i;
      const RE_IE = /^\[(?:redacted(?:-url|-target)?|local-path|defanged-uri:[a-z0-9+.-]+)\](?:[)\]}|<>"']|$)/i;
      const hDC = (p) => p < rE && s[p] === ":" && p + 1 < rE && !"/\\?#)]}|".includes(s[p + 1]) && !RE_DE.test(s.slice(p + 1, Math.min(rE, p + 48)));
      const hSP = (p) => p < rE && ("/\\".includes(s[p]) || ("?#".includes(s[p]) && p + 1 < rE) || (s[p] === "|" && pdfSarifPipeGtPathEndCached(s, p, rE, pFb) !== -1));
      let oaS = -1, oaE = -1, oaH = -1, oaHn = -1, oaA = -1, oaU = 0, oaUs = -1, oaNg = -2, oaNl = -2, oaNgF = -1, oaNlF = -1;
      const hOC = (p, aNt = false) => {
        if (p >= rE || !"<>([:".includes(s[p])) return false;
        if (oaS !== -1 && oaS <= p && p < oaE) { const eh = aNt ? Math.max(oaH, oaHn) : oaH; if (!oaU || p < oaUs) return eh >= p; if (oaA < p) return false; if (eh >= p) return true; }
        let k = p, hit = -1, hNt = -1, hAll = -1, eu = 0, us = -1;
        while (k < rE) {
          const ch = s[k];
          if (ch === ">") { while (k < rE && s[k] === ">") k += 1; continue; }
          if (ch === ":") {
            if (hDC(k)) { hit = k; if (k > hAll) hAll = k; break; }
            const cm = PDF_SARIF_CHAIN_CC_RE.exec(s.slice(k + 1, Math.min(rE, k + 48)));
            if (cm) { k += 1 + cm[1].length; continue; }
            break;
          }
          if (ch === "(" || ch === "[" || ch === "<") { const dm = RE_CT.exec(s.slice(k, Math.min(rE, k + 32))); if (dm) { k += dm[0].length; continue; } }
          if (ch !== "<") break;
          let o = k;
          while (o < rE && s[o] === "<") o += 1;
          if (o < rE && isInAng(o, rE)) {
            if (oaNg === -2 || o < oaNgF || (oaNg !== -1 && o > oaNg)) { oaNgF = o; oaNg = s.indexOf(">", o); }
            if (oaNl === -2 || o < oaNlF || (oaNl !== -1 && o > oaNl)) { oaNlF = o; oaNl = s.indexOf("<", o); }
            const gt = oaNg, lt = oaNl;
            if (gt !== -1 && gt < rE && (lt === -1 || lt >= rE || gt < lt)) { let ge = gt; while (ge < rE && s[ge] === ">") ge += 1; k = ge; continue; }
            if (gt === -1 || gt >= rE) break;
          }
          let d = 1, m = k + 1, sd = 0, snc = 0, hb = -1, ha = -1;
          while (m < rE && d > 0) {
            const c = s[m];
            if (c === "<") { d += 1; m += 1; continue; }
            if (c === ">") { if (d >= 2) snc = 1; d -= 1; m += 1; continue; }
            if (c === ":" && m + 1 < rE && !"/\\?#)]}|>".includes(s[m + 1]) && (s[m + 1] === "<" || !RE_IE.test(s.slice(m + 1, Math.min(rE, m + 48))))) { ha = m; if (!sd || d >= 2 || snc) hb = m; }
            else if (d === 1 && "/\\?#)]}|".includes(c)) sd = 1;
            m += 1;
          }
          if (ha > hAll) hAll = ha;
          if (d === 0) { if (ha > hit) hit = ha; k = m; continue; }
          if (hb > hit) hit = hb;
          eu = 1; us = k; k = m; break;
        }
        if (!eu && k < rE) {
          let tc = 0, tnt = 0;
          if (k > p && !isInAng(k, rE) && !(s[k] !== "," && s[k] !== ";" && PDF_SARIF_AFTER_DELIM_SCHEME_RE.test(s.slice(k, Math.min(rE, k + 13))))) {
            let t = k, hc = 0;
            while (t < rE && !"/\\?#)]}|<>@\"'".includes(s[t]) && !pdfSarifDefLen(s, t)) { if (s[t] === ":") hc = 1; t += 1; }
            if (hc) {
              const hp = pdfSarifIsPathCh(s, t, rE) || (t < rE && ((s[t] === "|" && pdfSarifPipeGtPathEndCached(s, t, rE, pFb) !== -1) || ((s[t] === ">" || s[t] === "<" || pdfSarifDefLen(s, t)) && pdfSarifSkipCloserChainEnd(s, t, rE, pFb, 1) !== -1)));
              let se = t;
              for (let c = t - 1; c >= k; c -= 1) if (s[c] === ":") {
                const sg = s.slice(c + 1, se);
                if (sg && !/^\d{1,5}$/.test(sg) && !RE_IE.test(s.slice(c + 1, Math.min(rE, c + 48)))) { if (hp) tc = 1; else tnt = 1; break; }
                se = c;
              }
            }
          }
          if (tnt) hNt = k;
          if (hDC(k) || tc || (k > p && hSP(k))) { hit = k; if (k > hAll) hAll = k; }
        }
        if (k > oaE || oaS === -1 || (oaU && (!eu || us > oaUs))) { oaS = p; oaE = k; oaH = hit; oaHn = hNt; oaA = hAll; oaU = eu; oaUs = us; }
        return (aNt ? Math.max(hit, hNt) : hit) >= p;
      };
      let rCM = null, rGE = null;
      const gCG = (lp) => {
        if (!rCM) {
          rCM = new Map(); rGE = new Map();
          const st = [];
          for (let p = rS; p < rE; ) {
            const pc = s.charCodeAt(p);
            if (pc === 60) { st.push(p); p += 1; }
            else if (pc === 62) {
              let ge = p;
              while (ge < rE && s.charCodeAt(ge) === 62) ge += 1;
              for (let q = p; q < ge && st.length; q += 1) { rCM.set(st.pop(), q); rGE.set(q, ge); }
              p = ge;
            } else p += 1;
          }
        }
        return rCM.has(lp) ? rCM.get(lp) : -1;
      };
      let ocS = -1, ocE = -1, ocB = -1;
      const hOIA = (fp) => {
        if (fp >= rE) return false;
        if (ocS !== -1 && ocS <= fp && fp < ocE) return ocB >= fp;
        let k = fp;
        while (k < rE && !"/\\?#)]}|<>@\"'".includes(s[k])) k += 1;
        let se = k, lb = -1;
        for (let c = k - 1; c >= fp; c -= 1) if (s[c] === ":") { const sg = s.slice(c + 1, se); if (sg && !RE_IE.test(s.slice(c + 1, Math.min(rE, c + 48))) && !(/^\d{1,5}$/.test(sg) && !(se === k && k < rE && "/\\?#".includes(s[k])))) { lb = c; break; } se = c; }
        ocS = fp; ocE = k; ocB = lb;
        return lb >= fp;
      };
      if (nLt !== -1 && nLt < pos) nLt = s.indexOf("<", pos);
      if (nGt !== -1 && nGt < pos) nGt = s.indexOf(">", pos);
      while ((nLt !== -1 && nLt < rE) || (nGt !== -1 && nGt < rE)) {
        const hL = nLt !== -1 && nLt < rE, hG = nGt !== -1 && nGt < rE;
        if (hG && (!hL || nGt < nLt)) {
          const gt = nGt;
          let gE = gt;
          while (gE < rE && s[gE] === ">") gE += 1;
          ensureUrl(gt);
          const hO = oE !== -1 && oE <= gt && !oCl;
          let did = false;
          if (hO) {
            const isPg = gt > rS && s[gt - 1] === "|";
            const rPT = gE < rE && (isPg || !oLt || ob || op || oc) ? pdfSarifPipeGtTailEnd(s, gE, rE, pFb) : -1;
            const pT = rPT !== -1 && (rPT > gE || isPg) ? rPT : -1;
            if (pT !== -1) {
              let pS = gt;
              if (isPg) {
                const pF = Math.max(cur, oE);
                while (pS > pF && s[pS - 1] === "|") pS -= 1;
                if (oUpc >= pF && oUpcE === pS) pS = oUpc;
              }
              let cpN = 0;
              for (let qi = pS; qi < pT; qi += 1) {
                const qu = s.charCodeAt(qi);
                if (qu >= 0xd800 && qu <= 0xdbff && qi + 1 < pT && s.charCodeAt(qi + 1) >= 0xdc00 && s.charCodeAt(qi + 1) <= 0xdfff) qi += 1;
                cpN += 1;
              }
              out += s.slice(cur, pS) + "~".repeat(cpN);
              cur = oCP = gE = pT; oInA = false; did = true;
            } else if (oInA) {
              if (!isInAng(gE, rE) || hOC(gE)) {
                if (rAt === -2) rAt = rfindPdfSarifAt(s, rS, rE);
                const tsG = gt > oE && gt - oE <= 260 ? s.slice(oE, gt) : "";
                const pl = Boolean(tsG) && (PDF_SARIF_PLAIN_HOST_RE.test(tsG) || (tsG === "[redacted]" && PDF_SARIF_ALREADY_DEF_PREFIX_RE.test(s.slice(Math.max(rS, oE - 16), oE))));
                const isCm = isPdfCmGt(s, gt, oE);
                const oGt = (!oLt || isCm || isPg) && gE < rE && (hOC(gE) || hSP(gE) || (!pl && (oAt || oFc >= 0 || tsG.includes(":") || hOIA(gE))));
                if (oGt || (rAt > gt && !(pl && (gE === rE || !cont(gE))))) {
                  let pS = gt;
                  if (isPg) {
                    const pF = Math.max(cur, oE);
                    while (pS > pF && s[pS - 1] === "|") pS -= 1;
                    if (oUpc >= pF && oUpcE === pS) pS = oUpc;
                  }
                  out += s.slice(cur, pS) + "~".repeat(gE - pS);
                  cur = oCP = gE; did = true;
                }
              }
            } else if ((!oLt || isPdfCmGt(s, gt, oE) || isPg) && gE < rE) {
              let pS = gt;
              if (isPg) {
                const pF = Math.max(cur, oE);
                while (pS > pF && s[pS - 1] === "|") pS -= 1;
                if (oUpc >= pF && oUpcE === pS) pS = oUpc;
              }
              out += s.slice(cur, pS) + "~".repeat(gE - pS);
              cur = oCP = gE; did = true;
            }
          }
          if (!did && oE !== -1 && oE <= gE) { uS = gE; oE = -2; }
          pos = gE;
          if (nLt !== -1 && nLt < pos) nLt = s.indexOf("<", pos);
          if (nGt !== -1 && nGt < pos) nGt = s.indexOf(">", pos);
          continue;
        }
        const j = nLt;
        let oEnd = j;
        while (oEnd < rE && s[oEnd] === "<") oEnd += 1;
        ensureUrl(j);
        const hO = oE !== -1 && oE <= j && !oCl, inP = hO && !oInA;
        nLt = s.indexOf("<", oEnd);
        if (nGt !== -1 && nGt < oEnd) nGt = s.indexOf(">", oEnd);
        const ncg = nGt !== -1 && nGt < rE && (oEnd > j + 1 || (nLt !== -1 && nLt < nGt)) ? gCG(j) : -1;
        if (ncg === -1 && (nGt === -1 || nGt >= rE || (nLt !== -1 && nLt < nGt))) {
          let did = false;
          if (hO && oEnd < rE && (inP || !isInAng(oEnd, rE))) {
            if (rAt === -2) rAt = rfindPdfSarifAt(s, rS, rE);
            if (rPc === -2) {
              rPc = -1;
              for (let k = rE - 1; k >= rS; k -= 1) {
                const c = s[k];
                if (c === "/" || c === "\\" || ((c === "?" || c === "#") && k + 1 < rE)) { rPc = k; break; }
              }
            }
            const ts = j > oE && j - oE <= 260 ? s.slice(oE, j) : "";
            const pl = Boolean(ts) && (PDF_SARIF_PLAIN_HOST_RE.test(ts) || (ts === "[redacted]" && PDF_SARIF_ALREADY_DEF_PREFIX_RE.test(s.slice(Math.max(rS, oE - 16), oE))));
            if (inP || rAt >= oEnd || rPc >= oEnd || hOC(j) || (!pl && ((nGt !== -1 && nGt < rE) || oFc >= 0 || ts.includes(":") || hOIA(oEnd)))) {
              if (nLt !== -1 && nLt < rE) {
                let r = "";
                for (let k = j; k < nLt; k += 1) {
                  const c = s[k];
                  if (oInA && ("/\\?".includes(c) || (c === "#" && rAt <= k))) oInA = false;
                  r += '<>/\\?#()[]{}|"\''.includes(c) ? "~" : c;
                }
                out += s.slice(cur, j) + r; cur = oCP = pos = nLt; did = true;
              } else {
                let qL = rE;
                while (qL > oEnd && "'\" )]}|".includes(s[qL - 1]) && s[qL - 1] !== " ") qL -= 1;
                let needS = 0, ub = 0, up = 0, uc = 0;
                for (let k = oEnd; k < qL; k += 1) {
                  const c = s[k];
                  if (c === '"' || c === "'" || c === "|") { needS = 1; break; }
                  if (c === "[") ub += 1; else if (c === "]") { if (ub) ub -= 1; else { needS = 1; break; } }
                  else if (c === "(") up += 1; else if (c === ")") { if (up) up -= 1; else { needS = 1; break; } }
                  else if (c === "{") uc += 1; else if (c === "}") { if (uc) uc -= 1; else { needS = 1; break; } }
                }
                if (needS) {
                  let r = "~".repeat(oEnd - j); ub = up = uc = 0;
                  for (let k = oEnd; k < qL; k += 1) {
                    const c = s[k];
                    if (c === "<" || c === ">" || c === '"' || c === "'" || c === "|") r += "~";
                    else if (c === "[") { ub += 1; r += c; } else if (c === "]") { if (ub) { ub -= 1; r += c; } else r += "~"; }
                    else if (c === "(") { up += 1; r += c; } else if (c === ")") { if (up) { up -= 1; r += c; } else r += "~"; }
                    else if (c === "{") { uc += 1; r += c; } else if (c === "}") { if (uc) { uc -= 1; r += c; } else r += "~"; }
                    else r += c;
                  }
                  out += s.slice(cur, j) + r; cur = oCP = pos = qL;
                } else { out += s.slice(cur, j) + "~".repeat(oEnd - j); cur = oCP = pos = oEnd; }
                did = true;
              }
            }
          }
          if (!did) { if (oE !== -1 && oE <= oEnd) { uS = oEnd; oE = -2; } pos = oEnd; }
          continue;
        }
        const cGt = ncg !== -1 ? ncg : nGt;
        let gE;
        if (ncg !== -1) gE = rGE.get(cGt);
        else { gE = cGt; while (gE < rE && s[gE] === ">") gE += 1; }
        const isIn = isInAng(oEnd, cGt);
        if (hO) {
          let hIa = false;
          if (cGt > oEnd) {
            if (rAt === -2) rAt = rfindPdfSarifAt(s, rS, rE);
            if (rAt >= oEnd) { if (rNAt !== -1 && rNAt < oEnd) rNAt = s.indexOf("@", oEnd); hIa = rNAt !== -1 && rNAt < cGt; }
          }
          const ts2 = j > oE && j - oE <= 260 ? s.slice(oE, j) : "";
          const pl = Boolean(ts2) && (PDF_SARIF_PLAIN_HOST_RE.test(ts2) || (ts2 === "[redacted]" && PDF_SARIF_ALREADY_DEF_PREFIX_RE.test(s.slice(Math.max(rS, oE - 16), oE))));
          const rPT = !isIn && gE < rE ? pdfSarifPipeGtTailEnd(s, gE, rE, pFb) : -1;
          const pT = rPT !== -1 && (rPT > gE || (cGt > oEnd && s[cGt - 1] === "|")) ? rPT : -1;
          let hIoc = false;
          if (!isIn && !inP && cGt > oEnd) {
            if (rNOc !== -1 && rNOc < oEnd) {
              let ic = s.indexOf(":", oEnd); rNOc = -1;
              while (ic !== -1 && ic < rE) {
                if (ic + 1 < rE && !"/\\?#)]}|>".includes(s[ic + 1]) && !RE_IE.test(s.slice(ic + 1, Math.min(rE, ic + 48)))) { rNOc = ic; break; }
                ic = s.indexOf(":", ic + 1);
              }
            }
            hIoc = rNOc !== -1 && rNOc + 1 < cGt;
          }
          const iSH = ncg === -1 && PDF_SARIF_SAFE_HTML_RE.test(s.slice(j, Math.min(gE, j + 16)));
          const noC = gE === rE || (!cont(gE) && (inP || (!hSP(gE) && !hOC(gE, !iSH) && (iSH || !hOIA(gE)))));
          const sa = isIn && !inP && (pl || !hIa) && noC;
          const hCol = !inP && !pl && (oFc >= 0 || ts2.includes(":"));
          if (!sa && (inP || gE < rE || hIa || hCol || hIoc || pT !== -1) && !(!inP && pl && !hIa && !hIoc && pT === -1 && noC)) {
            const eG = pT !== -1 ? pT : gE, iAt = hIa ? rfindPdfSarifAt(s, oEnd, cGt) : -1, lim = hIa ? iAt : eG;
            let rep = "";
            for (let k = j; k < lim; k += 1) {
              const c = s[k];
              if (!hIa && oInA && k >= oEnd && k < cGt && ("\\?".includes(c) || (c === "/" && k + 1 < cGt) || (c === "#" && rAt <= k))) oInA = false;
              rep += '<>/\\?#()[]{}|:"\''.includes(c) ? "~" : c;
            }
            if (hIa) {
              for (let k = iAt; k < cGt; k += 1) {
                const c = s[k];
                if (oInA && k > iAt && ("/\\?".includes(c) || (c === "#" && rAt <= k))) oInA = false;
                rep += '<>()[]{}|"\''.includes(c) ? "~" : c;
              }
              rep += "~".repeat(eG - cGt);
            }
            if (pT !== -1) oInA = false;
            out += s.slice(cur, j) + rep;
            cur = oCP = pos = eG;
          } else {
            const adv = sa || ncg !== -1 ? oEnd : gE;
            if (oE !== -1 && oE <= adv) { uS = adv; oE = -2; }
            pos = adv;
          }
        } else {
          pos = isIn || ncg !== -1 ? oEnd : gE;
        }
        if (nLt !== -1 && nLt < pos) nLt = s.indexOf("<", pos);
        if (nGt !== -1 && nGt < pos) nGt = s.indexOf(">", pos);
      }
    }
    return cur ? out + s.slice(cur) : s;
  }

  function splitPdfSarifBalancedEnd(s, start, stop, runLastAt, memo) {
    let b = 0, p = 0, c = 0, inAuth = true, hs = start, dirty = false, sAt = false, fc = -1, co = -1, dOk = -1, chk = false, atPos = -1, ncPos = -1, pmPos = -1, pmOk = false, ea = -2;
    const lastAtCap = runLastAt === undefined ? -1 : runLastAt;
    const pFb = { f: -1, b: start }, tf = { f: -1 };
    const gEA = function () { return ea === -2 ? (ea = pdfSarifEmptyAuthEnd(s, start, stop, pFb)) : ea; };
    const isDone = function (i) {
      if (dirty || i <= hs || i - hs > 260) return false;
      const pre = s.slice(hs, i);
      if (hs === start && pre === "[redacted]" && PDF_SARIF_ALREADY_DEF_PREFIX_RE.test(s.slice(Math.max(0, start - 16), start))) return true;
      return PDF_SARIF_PLAIN_HOST_RE.test(pre);
    };
    const cont = function (i) {
      if (!inAuth || lastAtCap <= i) return false;
      if (!isDone(i)) {
        if (!chk) { chk = true; atPos = scanPdfSarifAuthAt(s, i + 1, stop, memo); }
        return i < atPos;
      }
      return scanPdfSarifAuthAt(s, i + 1, stop, memo) > i && Boolean(memo && (memo.c > i || memo.t || memo.n > i));
    };
    const df = {};
    const orphC = function (i) {
      if (i < co) return true;
      const cm = hasPdfCmPg(s, i + 1, stop, df, 1);
      if (sAt && cm) return true;
      if (!inAuth || fc === -1 || isDone(i) || (!dirty && fc > hs && fc - hs <= 63 && i - fc <= 6 && /^[0-9]{1,5}$/.test(s.slice(fc + 1, i)) && /^[A-Za-z0-9-]+$/.test(s.slice(hs, fc)))) return false;
      const e = pdfSarifSkipCloserChainEnd(s, i, stop, pFb, 1, 1);
      if (e !== -1) { co = e; return true; }
      return cm;
    };
    const hasMisTail = function (i) {
      if (!(b || p || c) || i + 1 >= stop) return false;
      if (ncPos <= i) { ncPos = i + 1; while (ncPos < stop && ")]}".includes(s[ncPos])) ncPos += 1; }
      if (ncPos >= stop) return false;
      const nc = s[ncPos];
      if (nc === "?") return ncPos + 1 < stop && !'"\''.includes(s[ncPos + 1]);
      if (",;.!".includes(nc)) { if (pmPos !== ncPos) { pmPos = ncPos; pmOk = pdfSarifChkMisP(s, ncPos, stop, pFb, tf); } return pmOk; }
      return !PDF_SARIF_AFTER_DELIM_SCHEME_RE.test(s.slice(ncPos, Math.min(stop, ncPos + 13)));
    };
    const contPathAt = function (i) {
      return !inAuth && lastAtCap > i && i + 1 < stop && s[i + 1] === "@" && scanPdfSarifAuthAt(s, i + 1, stop, memo) > i && Boolean(memo && memo.t);
    };
    const okC = function (i) { return cont(i) || (inAuth && i < gEA()) || i < dOk || hasMisTail(i) || orphC(i) || contPathAt(i); };
    for (let i = start; i < stop; i += 1) {
      const ch = s[i];
      if (inAuth) {
        if (ch === "@") { hs = i + 1; dirty = false; fc = -1; sAt = true; }
        else if (ch === ":") { if (fc === -1) fc = i; }
        else if ("/\\?".includes(ch)) {
          if (fc >= 0 && !isDone(i) && !(!dirty && fc > hs && fc - hs <= 63 && i - fc <= 6 && /^[0-9]{1,5}$/.test(s.slice(fc + 1, i)) && /^[A-Za-z0-9-]+$/.test(s.slice(hs, fc)))) sAt = true;
          inAuth = false;
        } else if (ch === "#" && !b) {
          if (!cont(i)) {
            if (fc >= 0 && !isDone(i) && !(!dirty && fc > hs && fc - hs <= 63 && i - fc <= 6 && /^[0-9]{1,5}$/.test(s.slice(fc + 1, i)) && /^[A-Za-z0-9-]+$/.test(s.slice(hs, fc)))) sAt = true;
            inAuth = false;
          } else dirty = true;
        }
      }
      if (ch === "[") { const dl = pdfSarifDefLen(s, i); if (dl && i + dl >= dOk) { const pt = pdfSarifSkipCloserChainEnd(s, i + dl, stop, pFb, 1); if (pt > dOk) dOk = pt; } b += 1; }
      else if (ch === "]") { if (b > 0) b -= 1; else if (!(i + 1 < stop && s[i + 1] === "(") && okC(i)) dirty = true; else return i; }
      else if (ch === "(") p += 1;
      else if (ch === ")") { if (p > 0) p -= 1; else if (okC(i)) dirty = true; else return i; }
      else if (ch === "{") c += 1;
      else if (ch === "}") { if (c > 0) c -= 1; else if (okC(i)) dirty = true; else return i; }
      else if (ch === "|" && !b && !p && !c) {
        if (
          cont(i) ||
          (inAuth && i < gEA()) ||
          i < dOk ||
          contPathAt(i) ||
          ((sAt || (inAuth && fc >= 0 && !isDone(i) && !(!dirty && fc > hs && fc - hs <= 63 && i - fc <= 6 && /^[0-9]{1,5}$/.test(s.slice(fc + 1, i)) && /^[A-Za-z0-9-]+$/.test(s.slice(hs, fc))))) &&
            hasPdfCmPg(s, i, stop, df, 0))
        ) dirty = true;
        else { const pe = pdfSarifPipeGtPathEndCached(s, i, stop, pFb); if (pe !== -1) { i = pe - 1; dirty = true; } else return i; }
      }
    }
    return stop;
  }

  function replacePdfSarifBalanced(s, prefixRe, fn, needAt) {
    prefixRe.lastIndex = 0;
    let out = "", cur = 0, runEnd = -1, runLastAt = -1, m;
    const memo = { s: -1, e: -1, p: -1, c: -1, t: false, n: -1 };
    while ((m = prefixRe.exec(s)) !== null) {
      const afterIdx = m.index + m[0].length;
      if (afterIdx >= runEnd) {
        PDF_SARIF_STOP_RE.lastIndex = afterIdx;
        const sm = PDF_SARIF_STOP_RE.exec(s);
        runEnd = sm ? sm.index : s.length;
        runLastAt = needAt ? rfindPdfSarifAt(s, afterIdx, runEnd) : -1;
        memo.s = -1;
      }
      const rep = fn(s, m, afterIdx, runEnd, runLastAt, memo);
      if (rep !== null) {
        out += s.slice(cur, m.index) + rep[0];
        cur = prefixRe.lastIndex = rep[1];
      } else {
        prefixRe.lastIndex = afterIdx;
      }
    }
    return cur ? out + s.slice(cur) : s;
  }

  const PDF_ZERO_SLASH_PREFIX_RE =
    /^(?:(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\.?(?:[:/?#\\,;)\]}|]|$)|(?:\d{1,3}\.){3}\d{1,3}\.?(?:[:/?#\\,;)\]}|]|$)|localhost\.?(?:[:/?#\\,;)\]}|]|$)|(?!(?:javascript|vbscript|data|blob):)[^\s"'<>/?#:]{0,256}:(?:[\\/]|[^\s"'<>/?#]+(?:[/\\]|[?#][^\s"']))|(?!(?:javascript|vbscript|data|blob):)(?:[^\s"'<>/?#:~][^\s"'<>/?#:]{0,255})?:[^\s"'<>/?#]+~|[^\s"'<>/?#:~]{0,256}~[^\s"'<>/?#]*(?:[/\\]|[?#][^\s"'])|\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]{1,44}(?:%[A-Za-z0-9_.-]{1,16})?\])/i;

  function defangSarifText(value, maxCodepoints) {
    const instRe = /[\[(<]\s*(?:\/\s*)?INST\s*[\])>]/gi;
    let s = stripSarifInvisible(value, 0)
      .replace(/\s+/g, " ")
      .replace(/SOPHON_UNTRUSTED_DOCUMENT/gi, "_FENCE_")
      .replace(/(?<!!)!+\[/g, "[img:")
      .replace(instRe, function (m) { return m.includes("/") ? "(/_INST_)" : "(_INST_)"; });
    s = neutralizePdfSarifAngles(s);
    const hasPdfAlphaRun = function (str, idx) {
      let k = idx - 1, a = -1;
      while (k >= 0 && /[A-Za-z0-9+.-]/.test(str[k])) { if (/[A-Za-z]/.test(str[k])) a = k; k -= 1; }
      return a >= 0 ? idx - a : 0;
    };
    const hasPdfPreSpTok = function (str, idx) {
      for (let k = idx - 1, lim = Math.max(0, idx - 260); k >= lim; k -= 1) {
        const c = str[k];
        if (c === ":") return /(?<![A-Za-z])(?:https?|wss?|ftp|sftp|ssh|mcp|file)$/i.test(str.slice(Math.max(0, k - 8), k));
        if ("/\\?#\"'<>)]}|".includes(c) || /\s/.test(c)) return false;
      }
      return false;
    };
    const pdfZRunCue = function (str, a, rE, z) {
      if (z.r !== rE) {
        z.r = rE; z.c = -1; z.t = -1; z.s = -2; z.k = -2; z.i = -2; z.h = -2;
        for (let k = rE - 1; k >= a && (z.c < 0 || z.t < 0); k -= 1) {
          const c = str[k];
          if (z.t < 0 && c === "~") z.t = k;
          if (z.c < 0 && (c === "/" || c === "\\" || ((c === "?" || c === "#") && k + 1 < rE && str[k + 1] !== '"' && str[k + 1] !== "'"))) z.c = k;
        }
      }
      return z.c;
    };
    const pdfZLongOk = function (str, a, rE, z) {
      const st = z || { r: -1, c: -1, t: -1, s: -2, k: -2, i: -2, h: -2 };
      const lc = pdfZRunCue(str, a, rE, st);
      const lt = st.t;
      if (lc <= a && lt <= a) return false;
      if (st.s !== -1 && st.s < a) {
        let sp = rE;
        for (let k = a; k < rE; k += 1) {
          const c = str[k];
          if (c === "/" || c === "\\" || c === "?" || c === "#") { sp = k; break; }
        }
        st.s = sp;
      }
      if (st.k !== -1 && st.k < a) {
        const ci = str.indexOf(":", a);
        st.k = ci !== -1 && ci < rE ? ci : -1;
      }
      if (st.i !== -1 && st.i < a) {
        const ti = str.indexOf("~", a);
        st.i = ti !== -1 && ti < rE ? ti : -1;
      }
      const sp = st.s, col = st.k, til = st.i;
      if (col >= 0 && col < sp) {
        if (col > a && col - a <= 10 && /^(?:javascript|vbscript|data|blob)$/i.test(str.slice(a, col))) return false;
        if (lc > col + 1 || (col + 1 < rE && (str[col + 1] === "/" || str[col + 1] === "\\"))) return true;
        if (str[a] !== "~" && lt > col + 1) return true;
      }
      if (til >= 0 && til < sp && lc > til) return true;
      if (sp > a && sp < rE && (str[sp] === "/" || str[sp] === "\\")) {
        if (st.h !== -1 && st.h < a) {
          let nh = rE;
          for (let k = a; k < rE; k += 1) {
            const cc = str.charCodeAt(k);
            if (!((cc >= 65 && cc <= 90) || (cc >= 97 && cc <= 122) || (cc >= 48 && cc <= 57) || cc === 45 || cc === 46)) { nh = k; break; }
          }
          st.h = nh;
        }
        if (st.h >= sp && /\.[A-Za-z]{2,}\.?$/.test(str.slice(Math.max(a, sp - 64), sp))) return true;
      }
      return false;
    };
    const runUrlPass = function (inp, retry = 1) {
      let noAtUntil = -1, sk = 0, em = 0, zB = -1;
      const qc = { e: -1, a: -1, d: {} };
      const zSt = { r: -1, c: -1, t: -1, s: -2, k: -2, i: -2, h: -2 };
      const zE = { r: -1, c: -1, t: -1, s: -2, k: -2, i: -2, h: -2 };
      const zF = { f: -1, b: -1 };
      const out = replacePdfSarifBalanced(
        inp,
        /(?<![A-Za-z0-9_+.-])([A-Za-z0-9_+.-]+):[\\/]{2,}|(?<![A-Za-z])(?:(https?|wss?|ftp|sftp|ssh|mcp|file):[\\/](?![\\/])|(file):(?=[A-Za-z]:[\\/])|(https?|wss?|ftp|sftp|ssh|mcp|file):(?![\\/]))/gi,
        function (str, m, afterIdx, runEnd, runLastAt, memo) {
          let lead = "", sch = "", isSec = 0;
          if (m[1]) { const sp = splitPdfSch(m[1]); if (!sp) return null; lead = sp[0]; sch = sp[1]; isSec = sp[2]; }
          else sch = m[2] || m[3] || m[4];
          const urlStart = m.index + lead.length;
          const isZeroSlash = Boolean(m[4]);
          const sepPrefix = !m[1] && (hasPdfAlphaRun(str, urlStart) || hasPdfPreSpTok(str, urlStart)) ? " " : "";
          const emptyAng = function () {
            if (isSec && m[1]) return [lead + sepPrefix + "[redacted-target]" + (afterIdx < str.length && (str[afterIdx] === "<" || str[afterIdx] === ">") ? " " : ""), afterIdx];
            if (afterIdx < str.length && (str[afterIdx] === "<" || str[afterIdx] === ">")) {
              return isZeroSlash ? [lead + str.slice(urlStart, afterIdx) + " ", afterIdx] : [lead + sepPrefix + defangPdfSchemeName(sch) + "://[redacted] ", afterIdx];
            }
            return null;
          };
          if (afterIdx >= runEnd && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
            const pe = pdfQEndAt(str, afterIdx, urlStart, qc);
            if (pe > afterIdx && (!isZeroSlash || /^file$/i.test(sch) || pdfQHasPath(str.slice(afterIdx, pe), 1))) {
              return [lead + sepPrefix + "[redacted-target]" + (pe < str.length && (str[pe] === "<" || str[pe] === ">") ? " " : ""), pe];
            }
          }
          if (afterIdx >= runEnd) return emptyAng();
          if (isZeroSlash) {
            const uB = afterIdx < zB && runLastAt < afterIdx;
            const zL = uB ? zB : runEnd;
            const cZ = uB ? zE : zSt;
            if (str[afterIdx] === "~" && runLastAt < afterIdx && pdfZRunCue(str, afterIdx, zL, cZ) <= afterIdx) { sk = 1; return null; }
            const peek = str.slice(afterIdx, Math.min(zL, afterIdx + 260));
            if (PDF_INNER_SCHEME_RE.test(peek)) { sk = 1; return null; }
            if ((runLastAt < afterIdx || urlStart < noAtUntil) && !PDF_ZERO_SLASH_PREFIX_RE.test(peek) && !(zL > afterIdx + 260 && pdfZLongOk(str, afterIdx, zL, cZ))) { sk = 1; return null; }
          }
          const end = splitPdfSarifBalancedEnd(str, afterIdx, runEnd, runLastAt, memo);
          if (end <= afterIdx) return emptyAng();
          const core = str.slice(urlStart, end);
          const restAfter = str.slice(afterIdx, end);
          const isMdClose = str[end] === "]" && end + 1 < runEnd && str[end + 1] === "(";
          const trailSep =
            end < str.length &&
            (str[end] === "<" ||
              str[end] === ">" ||
              (str[end] === "|" && end + 1 < str.length && str[end + 1] === ">") ||
              (end < runEnd && !isMdClose && ")]}|".includes(str[end]) && runLastAt > end && /[\/\\?#]/.test(restAfter)))
              ? " "
              : "";
          const isAlreadyDef = /^unc$/i.test(sch) || (defangPdfSchemeName(sch) === sch.toLowerCase() && !isSec);
          if (isAlreadyDef && restAfter === "[redacted]") {
            return [lead + sepPrefix + (/^unc$/i.test(sch) ? "UNC://[redacted]" : PDF_SECRET_SCHEME_RE.test(sch) ? "[redacted-target]" : sch + "://[redacted]") + trailSep, end];
          }
          if (
            isAlreadyDef &&
            !/^unc$/i.test(sch) &&
            !restAfter.includes("@") &&
            !/[\/\\?#]/.test(restAfter) &&
            classifyPdfRedactedHost(restAfter.toLowerCase()) === "ok"
          ) {
            return trailSep ? [lead + core + trailSep, end] : null;
          }
          if (/^unc$/i.test(sch)) return [lead + sepPrefix + "UNC://[redacted]" + trailSep, end];
          if (isZeroSlash) {
            const rest = core.slice(sch.length + 1);
            const atIdx = rest.indexOf("@");
            const hasAt = atIdx >= 0 && rest.length > 1;
            if (atIdx < 0 && end > noAtUntil) noAtUntil = end;
            let zOk = hasAt || PDF_ZERO_SLASH_PREFIX_RE.test(rest.length > 260 ? rest.slice(0, 260) : rest) || (rest.length > 260 && pdfZLongOk(str, afterIdx, end, zE));
            if (!zOk && end < runEnd && (pdfZRunCue(str, afterIdx, runEnd, zSt) >= end || runLastAt >= end)) {
              const ci = rest.indexOf(":");
              if (ci >= 0 && ci <= 256 && ci + 1 < rest.length && !/[\/\\?#]/.test(rest.slice(0, ci)) && !(ci > 0 && /^(?:javascript|vbscript|data|blob)$/i.test(rest.slice(0, ci))) && !/^[0-9]{1,5}$/.test(rest.slice(ci + 1))) zOk = true;
            }
            if (PDF_INNER_SCHEME_RE.test(rest) || !zOk) {
              sk = 1;
              if (end < runEnd && runLastAt < afterIdx && !str.startsWith("--~", end + 1) && pdfSarifSkipCloserChainEnd(str, end, runEnd, zF, 1, 1) === -1 && end > zB) zB = end;
              return rest === "@" && end < str.length && (str[end] === "<" || str[end] === ">") ? [lead + core + " ", end] : null;
            }
          }
          const red = redactPdfSarifTarget(core);
          const def = defangPdfSchemeName(sch);
          if (/^file:\/\//i.test(red)) { if (isZeroSlash) em = 1; return [lead + sepPrefix + "fxle://" + red.slice(7) + trailSep, end]; }
          const sl = sch.length;
          const outTok = sl <= 25 && red.length > sl && red[sl] === ":" && red.slice(0, sl).toLowerCase() === sch.toLowerCase() ? def + red.slice(sl) : red;
          if (isZeroSlash && outTok.includes("://")) em = 1;
          return [lead + sepPrefix + outTok + trailSep, end];
        },
        true,
      );
      return retry && sk && em ? runUrlPass(out, 0) : out;
    };
    const runProtoRelPass = function (inp) {
      const qc = { e: -1, a: -1, d: {} };
      return replacePdfSarifBalanced(
        inp,
        /(?<![A-Za-z0-9/\\])(?:\/+[\\/][\\/]*|\\+\/[\\/]*)/g,
        function (str, m, afterIdx, runEnd, runLastAt, memo) {
          if (m.index > 0 && str[m.index - 1] === ":" && hasPdfAlphaRun(str, m.index - 1) >= 2) return null;
          const leadSep = m.index > 0 && (str[m.index - 1] === "@" || str[m.index - 1] === ":") ? " " : "";
          if (afterIdx >= runEnd && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
            const pe = pdfQEndAt(str, afterIdx, m.index, qc);
            return pe > afterIdx && pdfQHasPath(str.slice(afterIdx, pe), 0) ? [leadSep + "[redacted-url]" + (pe < str.length && (str[pe] === "<" || str[pe] === ">") ? " " : ""), pe] : null;
          }
          const end = splitPdfSarifBalancedEnd(str, afterIdx, runEnd, runLastAt, memo);
          if (end > afterIdx) return [leadSep + "[redacted-url]", end];
          return afterIdx < str.length && (str[afterIdx] === "<" || str[afterIdx] === ">") ? [leadSep + "[redacted-url] ", afterIdx] : null;
        },
        true,
      );
    };
    const afterUrl1 = runUrlPass(s);
    s = runProtoRelPass(afterUrl1);
    let pdfSarifDangerWsEnd = -1;
    const dQc = { e: -1, a: -1, d: {} };
    s = replacePdfSarifBalanced(s, /(?<![A-Za-z])(javascript|vbscript|data|blob)(?:[\s\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]|&#0*58;?|&#x0*3a;?|&colon;)*(?::|&#0*58;?|&#x0*3a;?|&colon;)/gi, function (str, m, afterIdx, runEnd, runLastAt, memo) {
      if (isPdfAlphaSchPfx(str, m.index)) return null;
      const low = m[1].toLowerCase();
      if (/\s/.test(m[0]) && m.index >= 3 && str.slice(m.index - 3, m.index) === "://") return null;
      if (afterIdx >= runEnd && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
        const pe = pdfQEndAt(str, afterIdx, m.index, dQc);
        if (pe > afterIdx) return ["[defanged-uri:" + low + "]" + (pe < str.length && (str[pe] === "<" || str[pe] === ">") ? " " : ""), pe];
      }
      let effEnd = runEnd;
      if (!(m.index > 0 && str[m.index - 1] === "<") && runEnd < str.length && (str[runEnd] === "<" || str[runEnd] === ">")) {
        if (pdfSarifDangerWsEnd <= runEnd) {
          let p = runEnd;
          while (p < str.length && str[p] !== " " && str[p] !== '"' && str[p] !== "'") p += 1;
          pdfSarifDangerWsEnd = p;
        }
        effEnd = pdfSarifDangerWsEnd;
      }
      const end = splitPdfSarifBalancedEnd(str, afterIdx, effEnd, runLastAt, memo);
      const sep = end < str.length && (str[end] === "<" || str[end] === ">") ? " " : "";
      return ["[defanged-uri:" + low + "]" + sep, end];
    }, true);
    const runUncPass = function (inp) {
      if (!inp.includes("\\\\")) return inp;
      const uQc = { e: -1, a: -1, d: {} };
      return replacePdfSarifBalanced(inp, /(?<![A-Za-z0-9/\\])\\{2,}/g, function (str, m, afterIdx, runEnd, runLastAt, memo) {
        if (m.index > 0 && str[m.index - 1] === ":" && hasPdfAlphaRun(str, m.index - 1) >= 2) return null;
        const leadSep = m.index > 0 && (str[m.index - 1] === "@" || ("+.-".includes(str[m.index - 1]) && hasPdfAlphaRun(str, m.index))) ? " " : "";
        if (afterIdx >= runEnd && afterIdx < str.length && (str[afterIdx] === "'" || str[afterIdx] === '"')) {
          const pe = pdfQEndAt(str, afterIdx, m.index, uQc);
          return pe > afterIdx && pdfQHasPath(str.slice(afterIdx, pe), 1) ? [leadSep + "UNC://[redacted]" + (pe < str.length && (str[pe] === "<" || str[pe] === ">") ? " " : ""), pe] : null;
        }
        let b = 0, p = 0, c = 0, ok = false, okPos = -1, atPos = -1, colPos = -1, scanEnd = runEnd;
        for (let i = afterIdx; i < runEnd; i += 1) {
          const ch = str[i];
          if (ch === "/") { if (i === afterIdx) return null; ok = true; okPos = i; break; }
          if (ch === "\\") { if (i === afterIdx) return null; ok = true; okPos = i; break; }
          if (ch === "@" && i > afterIdx) { ok = true; okPos = atPos = i; break; }
          if (ch === ":" && colPos < 0) colPos = i;
          else if (ch === "[") b += 1;
          else if (ch === "]") { if (b) b -= 1; else if (runLastAt <= i && !p && !c) { scanEnd = i; break; } }
          else if (ch === "(") p += 1;
          else if (ch === ")") { if (p) p -= 1; else if (runLastAt <= i && !b && !c) { scanEnd = i; break; } }
          else if (ch === "{") c += 1;
          else if (ch === "}") { if (c) c -= 1; else if (runLastAt <= i && !b && !p) { scanEnd = i; break; } }
          else if (ch === "|" && !b && !p && !c && runLastAt <= i) { scanEnd = i; break; }
        }
        const nonPort = (e) => colPos >= afterIdx && colPos + 1 < e && !/^(?:\d{1,5}$|\[(?:local-path|redacted|defanged-uri:))/.test(str.slice(colPos + 1, e));
        if (!ok && nonPort(scanEnd)) { ok = true; okPos = colPos; }
        if (!ok) return scanEnd < str.length && (str[scanEnd] === "<" || str[scanEnd] === ">") ? [str.slice(m.index, scanEnd) + " ", scanEnd] : null;
        const end = splitPdfSarifBalancedEnd(str, afterIdx, runEnd, runLastAt, memo);
        if (end > afterIdx && okPos < end && (atPos < 0 || atPos + 1 < end || nonPort(atPos))) return [leadSep + "UNC://[redacted]", end];
        return end < str.length && (str[end] === "<" || str[end] === ">") ? [str.slice(m.index, end) + " ", end] : null;
      }, true);
    };
    s = runUncPass(s);
    s = s
      .replace(/<\|/g, "(|")
      .replace(/\|>/g, "|)")
      .replace(/<</g, "((")
      .replace(/>>/g, "))")
      .replace(/</g, "(")
      .replace(/>/g, ")")
      .replace(instRe, function (m) { return m.includes("/") ? "(/_INST_)" : "(_INST_)"; })
      .replace(/\(\(\s*(?:\/\s*)?SYS\s*\)\)/gi, function (m) { return m.includes("/") ? "((/_SYS_))" : "((_SYS_))"; })
      .replace(/#{3,}/g, "[h3]")
      .replace(/(?<!!)!+\[/g, "[img:")
      .replace(/ +/g, " ")
      .trim();
    let nPdfSep = -2;
    s = replacePdfSarifBalanced(s, /(?<![A-Za-z0-9])[A-Za-z]:[\\/](?![\\/])/g, function (str, m, afterIdx, runEnd) {
      if (nPdfSep !== -1 && nPdfSep < afterIdx) nPdfSep = str.indexOf("://", afterIdx);
      const end = splitPdfSarifBalancedEnd(str, m.index, nPdfSep >= afterIdx && nPdfSep < runEnd ? nPdfSep : runEnd);
      if (end <= afterIdx) return null;
      const segs = str.slice(m.index, end).split(/[\\/]+/).filter(Boolean);
      return segs.length >= 3 ? ["[local-path]/" + segs[segs.length - 1], end] : null;
    });
    nPdfSep = -2;
    s = replacePdfSarifBalanced(s, /(?<![A-Za-z0-9._-])\/(?:Users|home|root|private\/var|var\/folders|etc)\//gi, function (str, m, afterIdx, runEnd) {
      if (nPdfSep !== -1 && nPdfSep < afterIdx) nPdfSep = str.indexOf("://", afterIdx);
      const end = splitPdfSarifBalancedEnd(str, m.index, nPdfSep >= afterIdx && nPdfSep < runEnd ? nPdfSep : runEnd);
      if (end <= afterIdx) return null;
      const base = str.slice(m.index, end).split(/[\\/]+/).filter(Boolean).pop() || "redacted";
      return ["[local-path]/" + base.slice(0, 64), end];
    });
    if (s.includes("![")) s = s.replace(/(?<!!)!+\[/g, "[img:");
    if (s !== afterUrl1 && (s.includes(":") || /\/\/|\/\\|\\\/|\\\\/.test(s))) {
      s = runUncPass(runProtoRelPass(runUrlPass(s)));
      if (s.includes("![")) s = s.replace(/(?<!!)!+\[/g, "[img:");
      s = s.replace(/ +/g, " ").trim();
    }
    if (!maxCodepoints || s.length <= maxCodepoints) return s;
    const cps = Array.from(s);
    if (cps.length <= maxCodepoints) return s;
    if (maxCodepoints <= 3) return ".".repeat(maxCodepoints);
    const bud = maxCodepoints - 4;
    let sl = cps.slice(0, bud).join("");
    if (cps[bud] !== " ") {
      const sp = sl.lastIndexOf(" ");
      if (sp > 0) {
        const tk = sl.slice(sp + 1);
        if (tk.includes("://") || (tk.includes("[") && !tk.includes("]")) || PDF_SARIF_TRUNC_SCHEME_RE.test(tk)) sl = sl.slice(0, sp);
      } else {
        const rm = PDF_SARIF_TRUNC_SCHEME_RE.exec(sl);
        if (rm) sl = sl.slice(0, rm.index);
        else if (sl.includes("[") && !sl.includes("]")) sl = sl.slice(0, sl.lastIndexOf("["));
      }
    }
    sl = sl.trimEnd();
    if (!sl) return "...";
    const sp2 = sl.lastIndexOf(" ");
    const lt = sp2 >= 0 ? sl.slice(sp2 + 1) : sl;
    return sl + (lt.includes("://") || /[:\]/]$/.test(lt) ? " ..." : "...");
  }

  function encodeSarifUri(fileName) {
    const normalized = stripSarifInvisible(fileName || "document.pdf", 0).replace(/[\\/]+$/, "");
    const parts = normalized.split(/[\\/]+/);
    const lastSeg = parts.length > 0 ? parts[parts.length - 1] : "";
    const rawBase = lastSeg && !/^\.+$/.test(lastSeg) ? lastSeg : "document.pdf";
    const cps = Array.from(rawBase);
    const base = cps.length > 240 ? cps.slice(0, 240).join("") : rawBase;
    return encodeURIComponent(base).replace(/[!'()*]/g, function (ch) {
      return "%" + ch.charCodeAt(0).toString(16).toUpperCase();
    });
  }

  function classifyPdfFindingRule(f) {
    const title = String((f && f.title) || "");
    const sev = String((f && f.severity) || "info");
    if (sev === "info") {
      if (/\/OCProperties|Optional Content Groups/i.test(title)) {
        return { ruleId: "SOPHON-PDF-005", level: "note" };
      }
      return null;
    }
    if (/canary/i.test(title)) {
      return { ruleId: "SOPHON-PDF-002", level: "error" };
    }
    if (/black-box overlay|dark PDF annotation overlay|CropBox/i.test(title)) {
      return { ruleId: "SOPHON-PDF-001", level: "error" };
    }
    if (/Embedded document metadata/i.test(title)) {
      return { ruleId: "SOPHON-PDF-003", level: "warning" };
    }
    if (/incremental %%EOF/i.test(title)) {
      return { ruleId: "SOPHON-PDF-004", level: "warning" };
    }
    if (/Unflattened PDF annotations|Unflattened AcroForm/i.test(title)) {
      return { ruleId: "SOPHON-PDF-005", level: "warning" };
    }
    if (/Missing %PDF-/i.test(title)) {
      return { ruleId: "SOPHON-PDF-006", level: "error" };
    }
    return { ruleId: "SOPHON-PDF-006", level: sev === "high" ? "error" : "warning" };
  }

  function buildPdfSarifReport(report) {
    const rep = report && typeof report === "object" ? report : {};
    const uri = encodeSarifUri(rep.fileName || rep.file || "document.pdf");
    const findings = Array.isArray(rep.findings) ? rep.findings : [];
    const results = [];
    for (const f of findings) {
      const mapped = classifyPdfFindingRule(f);
      if (!mapped) continue;
      const title = defangSarifText(f.title || "", 200);
      const detail = defangSarifText(f.detail || "", 400);
      const text = defangSarifText(detail ? title + ": " + detail : title, 600);
      results.push({
        ruleId: mapped.ruleId,
        level: mapped.level,
        message: { text },
        locations: [{ physicalLocation: { artifactLocation: { uri } } }],
      });
    }
    const sig = rep.signals && typeof rep.signals === "object" ? rep.signals : {};
    const isInvalid = rep.valid_pdf_header === false || Boolean(rep.error) || Boolean(sig.is_invalid_or_unreadable);
    const isEncrypted = Boolean(rep.is_encrypted || sig.is_encrypted);
    const rawUninsp =
      rep.uninspected_streams != null
        ? rep.uninspected_streams
        : sig.uninspected_streams != null
          ? sig.uninspected_streams
          : rep.summary && rep.summary.uninspected_streams;
    const pdfUninspected = Number(rawUninsp);
    const hasUninspected = Number.isFinite(pdfUninspected) && pdfUninspected > 0;
    const pdfTruncated = Boolean(
      rep.truncated ||
      (rep.budget && rep.budget.truncated) ||
      (rep.summary && rep.summary.truncated) ||
      (rep.inspection_coverage && rep.inspection_coverage.truncated) ||
      (rep.preview_budget && rep.preview_budget.truncated),
    );
    const has006 = results.some(function (r) { return r.ruleId === "SOPHON-PDF-006"; });
    if ((isInvalid || isEncrypted) && !has006) {
      const level = isInvalid ? "error" : "warning";
      const reason =
        rep.error ||
        sig.invalid_reason ||
        (rep.valid_pdf_header === false || sig.is_invalid_or_unreadable
          ? "Missing valid %PDF- header"
          : "Encrypted PDF limited static byte-level inspection");
      results.push({
        ruleId: "SOPHON-PDF-006",
        level,
        message: { text: defangSarifText("Could not statically inspect " + uri + ": " + reason, 360) },
        locations: [{ physicalLocation: { artifactLocation: { uri } } }],
      });
    } else if (hasUninspected && !has006) {
      results.push({
        ruleId: "SOPHON-PDF-006",
        level: results.length === 0 ? "warning" : "note",
        message: { text: defangSarifText("Static PDF audit coverage caveat: " + pdfUninspected + " uninspected PDF stream(s) in " + uri + ".", 360) },
        locations: [{ physicalLocation: { artifactLocation: { uri } } }],
      });
    } else if (pdfTruncated && results.length === 0) {
      results.push({
        ruleId: "SOPHON-PDF-006",
        level: "warning",
        message: { text: defangSarifText("Payload was truncated by token budget for " + uri + "; run CLI --sarif for full exhaustive SARIF export.", 320) },
        locations: [{ physicalLocation: { artifactLocation: { uri } } }],
      });
    }
    return {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "sophon-pdf-audit",
              version: ENGINE_VERSION,
              informationUri: "https://github.com/Sophon-LLC/sophon-mcp",
              rules: PDF_SARIF_RULES,
            },
          },
          results,
        },
      ],
    };
  }

  const api = {
    VERSION: ENGINE_VERSION,
    PDF_SARIF_RULES,
    inspectPdfBytes,
    buildPdfSarifReport,
    defangSarifText,
    encodeSarifUri,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.CuePdfRedactionEngine = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : typeof window !== "undefined" ? window : this);
