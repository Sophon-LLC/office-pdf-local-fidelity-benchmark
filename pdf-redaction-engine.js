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

  const api = {
    VERSION: ENGINE_VERSION,
    inspectPdfBytes,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.CuePdfRedactionEngine = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : typeof window !== "undefined" ? window : this);
