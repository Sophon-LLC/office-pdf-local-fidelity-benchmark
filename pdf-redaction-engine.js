/**
 * Cue Office Local PDF Redaction & Metadata Hygiene Engine (v2.0.1)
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

  const ENGINE_VERSION = "2.0.1";
  const MAX_PDF_BYTES = 50 * 1024 * 1024; // 50 MiB browser RAM limit
  const MAX_FLATE_STREAMS = 256;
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
    let trimmedEnd = rawBytes.length;
    while (trimmedEnd > 0 && (rawBytes[trimmedEnd - 1] === 10 || rawBytes[trimmedEnd - 1] === 13)) {
      trimmedEnd -= 1;
    }
    if (trimmedEnd <= 0) return { bytes: new Uint8Array(0), exceeded: false };
    const slice = rawBytes.subarray(0, trimmedEnd);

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

  function decodeHexStringToken(rawHex) {
    const bytes = hexToUint8(rawHex, 1024);
    if (bytes.length === 0) return "";
    if (bytes.length >= 2 && ((bytes[0] === 0xfe && bytes[1] === 0xff) || (bytes[0] === 0xff && bytes[1] === 0xfe))) {
      const dec = decodeBytesToCleanString(bytes);
      return dec || "<hex>";
    }
    // Single-byte printable ASCII or valid UTF-8 text; fallback to <hex> for custom CID glyph codes
    let allPrintableAscii = true;
    for (let i = 0; i < bytes.length; i += 1) {
      if (bytes[i] < 0x20 || bytes[i] > 0x7e) {
        allPrintableAscii = false;
        break;
      }
    }
    if (allPrintableAscii) {
      return asciiFromBytes(bytes).trim() || "<hex>";
    }
    if (UTF8_DECODER) {
      const u8Text = UTF8_DECODER.decode(bytes);
      if (!u8Text.includes("\ufffd")) {
        const clean = u8Text.replace(/[\x00-\x1f\x7f-\x9f]+/g, " ").replace(/\s+/g, " ").trim();
        if (clean.length > 0) return clean;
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
  function scanPdfLiteralString(str, startIdx, endIdx, captureText) {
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
    const text = rawBytes ? decodeBytesToCleanString(new Uint8Array(rawBytes)) : "";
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
  async function inspectPdfStreams(u8, latin1) {
    const streams = [];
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

          if (dictStr === null) {
            uninspectedStreams += 1;
            continue;
          }

          const isImageStream = /\/Subtype[ \t\r\n]{0,16}\/Image\b/.test(dictStr);
          const isObjStm = /\/Type[ \t\r\n]{0,16}\/ObjStm\b/.test(dictStr);
          const filterListMatch = dictStr.match(/\/Filter[ \t\r\n]{0,16}\[([^\]]*)\]/);
          const filterSingleMatch = !filterListMatch
            ? dictStr.match(/\/Filter[ \t\r\n]{0,16}(\/[A-Za-z0-9]+)/)
            : null;
          const filters = filterListMatch
            ? filterListMatch[1].match(/\/[A-Za-z0-9]+/g) || []
            : filterSingleMatch
              ? [filterSingleMatch[1]]
              : [];

          let dataEnd = declaredLen >= 0 && dataStart + declaredLen <= endIdx ? dataStart + declaredLen : endIdx;
          if (declaredLen < 0) {
            if (dataEnd > dataStart && u8[dataEnd - 1] === 0x0a) dataEnd -= 1;
            if (dataEnd > dataStart && u8[dataEnd - 1] === 0x0d) dataEnd -= 1;
          }

          if (filters.length === 0) {
            if (!isImageStream && dataEnd > dataStart) {
              streams.push({
                index: streamCount,
                isObjStm,
                content: latin1.slice(dataStart, dataEnd),
              });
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

          if (isImageStream || isImageOnlyFilter) {
            continue;
          }

          if (filters.length !== 1 || filters[0] !== "/FlateDecode") {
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
          streams.push({
            index: streamCount,
            isObjStm,
            content: asciiFromBytes(res.bytes),
          });
          continue;
        }
      }

      if (dictDepth === 0) lastDictStr = null;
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
  function extractContentSpansAndDarkRects(streamContent, state) {
    const spans = [];
    const rects = [];
    const n = streamContent.length;
    let i = 0;
    let dictDepth = 0;
    let darkFill = true;
    let ctm = [1, 0, 0, 1, 0, 0];
    const gsStack = [];
    let inText = false;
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
      gsStack.length = 0;
      inText = false;
      tm = [1, 0, 0, 1, 0, 0];
      tlm = [1, 0, 0, 1, 0, 0];
      tl = 0;
      opStack.length = 0;
      pendingPaths = [];
      currentBbox = null;
    };

    const emitTextSpan = (text) => {
      if (!text) return;
      const [px, py] = applyCtm(ctm, tm[4], tm[5]);
      if (!Number.isFinite(px) || !Number.isFinite(py)) return;
      if (state.totalSpans >= MAX_SPANS_TOTAL) {
        state.hitCap = true;
        return;
      }
      state.totalSpans += 1;
      spans.push({ text, x: Math.round(px * 100) / 100, y: Math.round(py * 100) / 100 });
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
        const res = scanPdfLiteralString(streamContent, i, n, dictDepth === 0 && inText);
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
            pushOp({ type: "hex", text: decodeHexStringToken(streamContent.slice(i + 1, close)) });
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
              const res = scanPdfLiteralString(streamContent, i, n, true);
              if (res.text && parts.length < 4096) parts += res.text;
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
              const dec = decodeHexStringToken(streamContent.slice(i + 1, close));
              if (dec && parts.length < 4096) parts += dec;
              i = close + 1;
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
          pushOp({ type: "arr", text: parts.trim() });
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
        tm = [1, 0, 0, 1, 0, 0];
        tlm = [1, 0, 0, 1, 0, 0];
        opStack.length = 0;
      } else if (tok === "ET") {
        inText = false;
        opStack.length = 0;
      } else if (inText && tok === "Tm") {
        const vals = getTrailingNums(opStack, 6);
        if (vals) {
          tm = vals;
          tlm = vals.slice();
        }
        opStack.length = 0;
      } else if (inText && (tok === "Td" || tok === "TD")) {
        const vals = getTrailingNums(opStack, 2);
        if (vals) {
          if (tok === "TD") tl = -vals[1];
          tlm = concatCtm([1, 0, 0, 1, vals[0], vals[1]], tlm);
          tm = tlm.slice();
        }
        opStack.length = 0;
      } else if (tok === "TL") {
        const vals = getTrailingNums(opStack, 1);
        if (vals) tl = vals[0];
        opStack.length = 0;
      } else if (inText && tok === "T*") {
        tlm = concatCtm([1, 0, 0, 1, 0, -tl], tlm);
        tm = tlm.slice();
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
        if (gsStack.length < 64) {
          gsStack.push({ darkFill, ctm: ctm.slice(), tl });
        } else {
          state.hitCap = true;
        }
        opStack.length = 0;
      } else if (tok === "Q") {
        if (gsStack.length > 0) {
          const prev = gsStack.pop();
          darkFill = prev.darkFill;
          ctm = prev.ctm;
          tl = prev.tl;
        }
        opStack.length = 0;
      } else if (tok === "cm") {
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
    let uninspectedStreams = streamScan.uninspectedStreams;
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
      if (!st.isObjStm) {
        const { spans, rects } = extractContentSpansAndDarkRects(st.content, scanState);
        for (const sp of spans) {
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
