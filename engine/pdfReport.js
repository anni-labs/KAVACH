/**
 * Pure Node.js PDF 1.4 Incident Report Generator
 * - Redacts PII/financial identifiers by default (`redactSensitiveData`)
 * - Embeds SIL Open Font License 1.1 NotoSansDevanagari TrueType font via PDF Type0 Identity-H (CIDFontType2)
 * - Uses HarfBuzz OpenType shaping (harfbuzzjs) for genuine Hindi & Marathi complex-script shaping
 *   (matra reordering, virama conjunct ligatures, Marathi locl alternates, GPOS mark offsets) + PDF ActualText/ToUnicode
 * - Multi-page pagination (up to 20 pages) and accurate binary byte-offset XRef table
 */

import fsSync from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { redactSensitiveData } from '../db/privacy.js';

let hb = null;
try {
  hb = await import('harfbuzzjs');
} catch {
  hb = null;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEVANAGARI_FONT_PATH = path.join(__dirname, '..', 'assets', 'fonts', 'NotoSansDevanagari-Regular.ttf');

const DEVANAGARI_DIGITS = { '०': '0', '१': '1', '२': '2', '३': '3', '४': '4', '५': '5', '६': '6', '७': '7', '८': '8', '९': '9' };
const DEVANAGARI_MAP = {
  अ: 'a', आ: 'aa', इ: 'i', ई: 'ee', उ: 'u', ऊ: 'oo', ए: 'e', ऐ: 'ai', ओ: 'o', औ: 'au', ऋ: 'ri',
  क: 'k', ख: 'kh', ग: 'g', घ: 'gh', च: 'ch', छ: 'chh', ज: 'j', झ: 'jh', ट: 't', ठ: 'th', ड: 'd', ढ: 'dh', ण: 'n',
  त: 't', थ: 'th', द: 'd', ध: 'dh', न: 'n', प: 'p', फ: 'ph', ब: 'b', भ: 'bh', म: 'm',
  य: 'y', र: 'r', ल: 'l', व: 'v', श: 'sh', ष: 'sh', स: 's', ह: 'h', ळ: 'l',
  'ा': 'a', 'ि': 'i', 'ी': 'ee', 'ु': 'u', 'ू': 'oo', 'े': 'e', 'ै': 'ai', 'ो': 'o', 'ौ': 'au', 'ं': 'n', 'ः': 'h', '्': '', 'ँ': 'n', '़': '', '।': '.'
};

export function normalizePdfText(str) {
  let s = String(str || '').replace(/₹/g, 'Rs.');
  let out = '';
  for (const ch of s) {
    if (DEVANAGARI_DIGITS[ch]) out += DEVANAGARI_DIGITS[ch];
    else if (DEVANAGARI_MAP[ch] !== undefined) out += DEVANAGARI_MAP[ch];
    else {
      const code = ch.charCodeAt(0);
      out += code >= 0x20 && code <= 0x7e ? ch : ' ';
    }
  }
  return out.replace(/[ \t]{2,}/g, ' ');
}

let cachedFont = null;

function parseTrueTypeFont(ttfPath) {
  if (cachedFont !== null) return cachedFont;
  let ttfBuf;
  try {
    ttfBuf = fsSync.readFileSync(ttfPath);
  } catch {
    cachedFont = false;
    return false;
  }

  const numTables = ttfBuf.readUInt16BE(4);
  const tables = new Map();
  for (let i = 0; i < numTables; i++) {
    const rec = 12 + i * 16;
    const tag = ttfBuf.toString('ascii', rec, rec + 4);
    const offset = ttfBuf.readUInt32BE(rec + 8);
    const length = ttfBuf.readUInt32BE(rec + 12);
    tables.set(tag, { offset, length });
  }

  const head = tables.get('head');
  const hhea = tables.get('hhea');
  const hmtx = tables.get('hmtx');
  const cmap = tables.get('cmap');
  if (!head || !hhea || !hmtx || !cmap) {
    cachedFont = false;
    return false;
  }

  const unitsPerEm = ttfBuf.readUInt16BE(head.offset + 18) || 1000;
  const scale = 1000 / unitsPerEm;
  const bbox = [
    Math.round(ttfBuf.readInt16BE(head.offset + 36) * scale),
    Math.round(ttfBuf.readInt16BE(head.offset + 38) * scale),
    Math.round(ttfBuf.readInt16BE(head.offset + 40) * scale),
    Math.round(ttfBuf.readInt16BE(head.offset + 42) * scale)
  ];
  const ascent = Math.round(ttfBuf.readInt16BE(hhea.offset + 4) * scale);
  const descent = Math.round(ttfBuf.readInt16BE(hhea.offset + 6) * scale);
  const numberOfHMetrics = ttfBuf.readUInt16BE(hhea.offset + 34);

  const os2 = tables.get('OS/2');
  const capHeight = os2 && os2.length >= 90 ? Math.round(ttfBuf.readInt16BE(os2.offset + 88) * scale) : Math.round(ascent * 0.7);

  const subCount = ttfBuf.readUInt16BE(cmap.offset + 2);
  let chosenSub = -1;
  let chosenPri = -1;
  for (let i = 0; i < subCount; i++) {
    const rec = cmap.offset + 4 + i * 8;
    const plat = ttfBuf.readUInt16BE(rec);
    const enc = ttfBuf.readUInt16BE(rec + 2);
    const subOff = cmap.offset + ttfBuf.readUInt32BE(rec + 4);
    const fmt = ttfBuf.readUInt16BE(subOff);
    let pri = 0;
    if (plat === 3 && enc === 10 && fmt === 12) pri = 4;
    else if (plat === 3 && enc === 1 && fmt === 4) pri = 3;
    else if (plat === 0 && (fmt === 12 || fmt === 4)) pri = 2;
    if (pri > chosenPri) {
      chosenPri = pri;
      chosenSub = subOff;
    }
  }

  const cpToGid = new Map();
  const gidToCp = new Map();
  const recordMap = (cp, gid) => {
    if (gid !== 0 && gid <= 0xffff) {
      cpToGid.set(cp, gid);
      if (!gidToCp.has(gid)) gidToCp.set(gid, cp);
    }
  };

  if (chosenSub >= 0) {
    const fmt = ttfBuf.readUInt16BE(chosenSub);
    if (fmt === 4) {
      const segCountX2 = ttfBuf.readUInt16BE(chosenSub + 6);
      const segCount = segCountX2 >> 1;
      const endBase = chosenSub + 14;
      const startBase = endBase + segCountX2 + 2;
      const deltaBase = startBase + segCountX2;
      const rangeBase = deltaBase + segCountX2;
      for (let i = 0; i < segCount; i++) {
        const start = ttfBuf.readUInt16BE(startBase + i * 2);
        const end = ttfBuf.readUInt16BE(endBase + i * 2);
        const delta = ttfBuf.readInt16BE(deltaBase + i * 2);
        const rangeOff = ttfBuf.readUInt16BE(rangeBase + i * 2);
        if (start === 0xffff && end === 0xffff) continue;
        for (let cp = start; cp <= end; cp++) {
          let gid = 0;
          if (rangeOff === 0) {
            gid = (cp + delta) & 0xffff;
          } else {
            const addr = rangeBase + i * 2 + rangeOff + (cp - start) * 2;
            const val = ttfBuf.readUInt16BE(addr);
            gid = val === 0 ? 0 : (val + delta) & 0xffff;
          }
          recordMap(cp, gid);
        }
      }
    } else if (fmt === 12) {
      const nGroups = ttfBuf.readUInt32BE(chosenSub + 12);
      for (let i = 0; i < nGroups; i++) {
        const grp = chosenSub + 16 + i * 12;
        const start = ttfBuf.readUInt32BE(grp);
        const end = ttfBuf.readUInt32BE(grp + 4);
        const startGid = ttfBuf.readUInt32BE(grp + 8);
        for (let cp = start; cp <= end; cp++) {
          recordMap(cp, startGid + (cp - start));
        }
      }
    }
  }

  const getAdvance = (gid) => {
    const idx = gid < numberOfHMetrics ? gid : Math.max(0, numberOfHMetrics - 1);
    return Math.round(ttfBuf.readUInt16BE(hmtx.offset + idx * 4) * scale);
  };

  let hbFont = null;
  let hbFace = null;
  let hbBlob = null;
  if (hb) {
    hbBlob = new hb.Blob(ttfBuf);
    hbFace = new hb.Face(hbBlob, 0);
    hbFont = new hb.Font(hbFace);
    hbFont.setScale(1000, 1000);
  }

  cachedFont = {
    compressedTtf: zlib.deflateSync(ttfBuf),
    rawLength: ttfBuf.length,
    bbox,
    ascent,
    descent,
    capHeight,
    cpToGid,
    gidToCp,
    getAdvance,
    hbFont,
    hbFace,
    hbBlob
  };
  return cachedFont;
}

export function shapeDevanagariText(text, lang = 'hi') {
  const fontData = parseTrueTypeFont(DEVANAGARI_FONT_PATH);
  const str = String(text || '');
  const normalizedLang = lang === 'mr' ? 'mr' : 'hi';
  if (!fontData) return { shaped: false, lang: normalizedLang, glyphs: [] };

  if (fontData.hbFont && hb) {
    const buf = new hb.Buffer();
    buf.addText(str);
    buf.guessSegmentProperties();
    buf.setLanguage(normalizedLang);
    buf.setClusterLevel(hb.ClusterLevel.MonotoneGraphemes);
    hb.shape(fontData.hbFont, buf);
    const items = buf.getGlyphInfosAndPositions();
    return {
      shaped: true,
      lang: normalizedLang,
      glyphs: items.map((g) => ({
        gid: g.codepoint,
        cluster: g.cluster,
        xAdvance: g.xAdvance,
        yAdvance: g.yAdvance,
        xOffset: g.xOffset,
        yOffset: g.yOffset
      }))
    };
  }

  const glyphs = [];
  let idx = 0;
  for (const ch of str) {
    const cp = ch.codePointAt(0);
    const gid = fontData.cpToGid.get(cp) || 0;
    glyphs.push({ gid, cluster: idx, xAdvance: fontData.getAdvance(gid), yAdvance: 0, xOffset: 0, yOffset: 0 });
    idx += ch.length;
  }
  return { shaped: false, lang: normalizedLang, glyphs };
}

function escapePdfAscii(str) {
  return String(str || '')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function toUtf16BeHex(str) {
  let hex = 'FEFF';
  for (let i = 0; i < str.length; i++) {
    hex += str.charCodeAt(i).toString(16).padStart(4, '0').toUpperCase();
  }
  return hex;
}

function wrapMixedLines(text, maxChars = 76) {
  const cleaned = String(text || '').replace(/\r/g, '').replace(/\s+/g, ' ').trim();
  if (!cleaned) return [''];
  const words = cleaned.split(' ');
  const lines = [];
  let cur = '';
  for (const w of words) {
    if ((cur + ' ' + w).trim().length > maxChars) {
      if (cur) lines.push(cur);
      if (w.length > maxChars) {
        for (let i = 0; i < w.length; i += maxChars) {
          lines.push(w.slice(i, i + maxChars));
        }
        cur = '';
      } else {
        cur = w;
      }
    } else {
      cur = (cur + ' ' + w).trim();
    }
  }
  if (cur) lines.push(cur);
  return lines.length ? lines : [''];
}

function detectSegmentLang(text, defaultLang) {
  if (/मराठी|तत्काळ|बँक|खाते|करा|नाही|दस्तऐवज|सांगा|तुमचे/i.test(text)) return 'mr';
  if (/हिन्दी|तुरंत|करें|बताएं|खाता|मांगा|साक्ष्य/i.test(text)) return 'hi';
  return defaultLang === 'mr' ? 'mr' : 'hi';
}

function renderMixedLineOps(text, size, bold, x, y, fontData, usedGids, lineLang = 'hi') {
  const ops = [];
  let cx = x;
  let cy = y;
  const segments = [];
  let curKind = null;
  let curBuf = '';

  for (const ch of String(text || '')) {
    const cp = ch.codePointAt(0);
    const isAscii = cp >= 0x20 && cp <= 0x7e;
    const unicodeGid = !isAscii && fontData ? fontData.cpToGid.get(cp) || 0 : 0;

    if (unicodeGid > 0) {
      if (curKind !== 'unicode' && curBuf) {
        segments.push({ kind: curKind, text: curBuf });
        curBuf = '';
      }
      curKind = 'unicode';
      curBuf += ch;
    } else if (isAscii) {
      if (curKind !== 'ascii' && curBuf) {
        segments.push({ kind: curKind, text: curBuf });
        curBuf = '';
      }
      curKind = 'ascii';
      curBuf += ch;
    } else {
      const fb = normalizePdfText(ch);
      if (fb) {
        if (curKind !== 'ascii' && curBuf) {
          segments.push({ kind: curKind, text: curBuf });
          curBuf = '';
        }
        curKind = 'ascii';
        curBuf += fb;
      }
    }
  }
  if (curBuf) segments.push({ kind: curKind, text: curBuf });

  for (const seg of segments) {
    if (seg.kind === 'unicode' && fontData) {
      const segLang = detectSegmentLang(seg.text, lineLang);
      const shaped = shapeDevanagariText(seg.text, segLang);

      // Wrap Unicode Devanagari cluster run with ActualText for faithful copy/paste despite matra reordering/ligatures
      ops.push(`/Span << /ActualText <${toUtf16BeHex(seg.text)}> >> BDC`);
      ops.push(`/F3 ${size} Tf`);

      let plainRunHex = '';
      let runStartX = cx;
      let runStartY = cy;

      const flushPlainRun = () => {
        if (!plainRunHex) return;
        ops.push(`1 0 0 1 ${runStartX.toFixed(2)} ${runStartY.toFixed(2)} Tm`);
        ops.push(`<${plainRunHex}> Tj`);
        plainRunHex = '';
      };

      for (const g of shaped.glyphs) {
        const gidHex = g.gid.toString(16).padStart(4, '0').toUpperCase();
        const advUnits = Number.isFinite(g.xAdvance) ? g.xAdvance : fontData.getAdvance(g.gid);
        const mappedCp = fontData.gidToCp.get(g.gid) || 0;
        if (!usedGids.has(g.gid)) {
          usedGids.set(g.gid, { cp: mappedCp, adv: fontData.getAdvance(g.gid) });
        }

        if (g.xOffset !== 0 || g.yOffset !== 0 || g.yAdvance !== 0) {
          flushPlainRun();
          const gx = cx + (g.xOffset * size) / 1000;
          const gy = cy + (g.yOffset * size) / 1000;
          ops.push(`1 0 0 1 ${gx.toFixed(2)} ${gy.toFixed(2)} Tm`);
          ops.push(`<${gidHex}> Tj`);
          cx += (g.xAdvance * size) / 1000;
          cy += (g.yAdvance * size) / 1000;
          runStartX = cx;
          runStartY = cy;
        } else {
          if (!plainRunHex) {
            runStartX = cx;
            runStartY = cy;
          }
          plainRunHex += gidHex;
          cx += (advUnits * size) / 1000;
        }
      }
      flushPlainRun();
      ops.push('EMC');
    } else {
      const fName = bold ? '/F2' : '/F1';
      ops.push(`${fName} ${size} Tf`);
      ops.push(`1 0 0 1 ${cx.toFixed(2)} ${cy.toFixed(2)} Tm`);
      ops.push(`(${escapePdfAscii(seg.text)}) Tj`);
      cx += seg.text.length * size * 0.52;
    }
  }
  return ops;
}

function buildToUnicodeCmap(usedGids) {
  const entries = [];
  for (const [gid, info] of usedGids.entries()) {
    if (!info.cp) continue;
    const srcHex = gid.toString(16).padStart(4, '0').toUpperCase();
    const dstHex = info.cp <= 0xffff ? info.cp.toString(16).padStart(4, '0').toUpperCase() : 'FFFD';
    entries.push(`<${srcHex}> <${dstHex}>`);
  }
  const chunks = [];
  for (let i = 0; i < entries.length; i += 100) {
    const slice = entries.slice(i, i + 100);
    chunks.push(`${slice.length} beginbfchar\n${slice.join('\n')}\nendbfchar`);
  }
  return (
    '/CIDInit /ProcSet findresource begin\n' +
    '12 dict begin\n' +
    'begincmap\n' +
    '/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n' +
    '/CMapName /KAVACH-UCS def\n' +
    '/CMapType 2 def\n' +
    '1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n' +
    (chunks.join('\n') || '0 beginbfchar\nendbfchar') +
    '\nendcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n'
  );
}

export function buildIncidentPdf(packet, { redact = true } = {}) {
  const safeIds = (packet.suspectIdentifiers || []).map((id) => (redact ? redactSensitiveData(id) : String(id)));
  const safeSummary = redact
    ? redactSensitiveData(packet.evidenceSummary || 'No summary supplied.')
    : String(packet.evidenceSummary || 'No summary supplied.');
  const safeCategory = redact
    ? redactSensitiveData(packet.category || 'Not supplied')
    : String(packet.category || 'Not supplied');

  const fontData = parseTrueTypeFont(DEVANAGARI_FONT_PATH);
  const usedGids = new Map();
  const docLang = packet.lang === 'mr' ? 'mr' : 'hi';

  const localizedBanner =
    packet.lang === 'hi'
      ? 'कवच शील्ड v4.0 — साइबर क्राइम हेल्पलाइन 1930 साक्ष्य रिपोर्ट'
      : packet.lang === 'mr'
        ? 'कवच शील्ड v4.0 — सायबर क्राईम हेल्पलाईन 1930 पुरावा दस्तऐवज'
        : null;

  const lines = [
    { text: 'KAVACH SHIELD v4.0 - CYBERCRIME HELPLINE 1930 EVIDENCE PACKET', size: 13, bold: true },
    ...(localizedBanner ? [{ text: localizedBanner, size: 11, lang: packet.lang }] : []),
    { text: `Reference ID: ${packet.referenceId || 'N/A'}`, size: 10 },
    { text: `Generated At: ${packet.generatedAt || new Date().toISOString()}`, size: 10 },
    { text: `Helpline: ${packet.helpline || '1930 / cybercrime.gov.in / Chakshu (sancharsaathi.gov.in)'}`, size: 10 },
    { text: `Privacy Mode: ${redact ? 'REDACTED BY DEFAULT (PII/Financial IDs masked)' : 'UNREDACTED (User requested)'}`, size: 9, bold: true },
    { text: '--------------------------------------------------------------------------', size: 10 },
    ...wrapMixedLines(`Category: ${safeCategory}`, 74).map((l) => ({ text: l, size: 11, bold: true, lang: docLang })),
    { text: `Risk Score: ${packet.riskScore !== null && packet.riskScore !== undefined ? `${packet.riskScore}/100` : 'Not assessed'}`, size: 11 },
    ...wrapMixedLines(`Suspect Identifiers: ${safeIds.join(', ') || 'None supplied'}`, 76).map((l) => ({ text: l, size: 10 })),
    { text: ' ', size: 8 },
    { text: 'Evidence Summary (UTF-8 OpenType Shaped Multilingual Support):', size: 10, bold: true },
    ...wrapMixedLines(safeSummary, 74).map((l) => ({ text: l, size: 10, lang: docLang })),
    { text: ' ', size: 8 },
    { text: 'Immediate Golden Hour Steps (English / हिन्दी / मराठी):', size: 11, bold: true },
    ...(packet.immediateSteps || []).flatMap((s, i) =>
      wrapMixedLines(`${i + 1}. ${s}`, 74).map((l) => ({ text: l, size: 10, lang: docLang }))
    ),
    { text: 'हिन्दी: तुरंत 1930 पर कॉल करें, बैंक खाता ब्लॉक कराएं और OTP/UPI PIN किसी को न बताएं।', size: 10, lang: 'hi' },
    { text: 'मराठी: तत्काळ 1930 वर कॉल करा, बँक खाते सुरक्षित करा आणि OTP/UPI PIN शेअर करू नका.', size: 10, lang: 'mr' },
    { text: 'Official Portals: National Helpline 1930 | https://cybercrime.gov.in | Chakshu', size: 9 },
    { text: ' ', size: 8 },
    { text: 'NOTICE: Local preparation packet only; NOT submitted to law enforcement automatically.', size: 9 }
  ];

  const pages = [];
  let currentOps = ['BT'];
  let y = 760;

  for (const item of lines) {
    if (y < 60) {
      currentOps.push('ET');
      pages.push(currentOps.join('\n'));
      if (pages.length >= 20) break;
      currentOps = ['BT'];
      y = 760;
    }
    if (item.text.trim()) {
      const ops = renderMixedLineOps(item.text, item.size, Boolean(item.bold), 48, y, fontData, usedGids, item.lang || docLang);
      currentOps.push(...ops);
    }
    y -= item.size + 6;
  }
  if (pages.length < 20) {
    currentOps.push('ET');
    pages.push(currentOps.join('\n'));
  }

  const objBuffers = [];
  const addObj = (id, contentBufOrStr) => {
    const content = Buffer.isBuffer(contentBufOrStr) ? contentBufOrStr : Buffer.from(contentBufOrStr, 'utf8');
    objBuffers.push(Buffer.concat([Buffer.from(`${id} 0 obj `, 'utf8'), content, Buffer.from(' endobj\n', 'utf8')]));
  };

  const hasUnicodeFont = Boolean(fontData);
  const basePageObj = hasUnicodeFont ? 9 : 5;
  const pageObjNums = pages.map((_, idx) => basePageObj + idx * 2);
  const fontDict = hasUnicodeFont ? '/Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >>' : '/Font << /F1 3 0 R /F2 4 0 R >>';

  addObj(1, '<< /Type /Catalog /Pages 2 0 R >>');
  addObj(2, `<< /Type /Pages /Kids [${pageObjNums.map((n) => `${n} 0 R`).join(' ')}] /Count ${pages.length} >>`);
  addObj(3, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>');
  addObj(4, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>');

  if (hasUnicodeFont) {
    const widths = [...usedGids.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([gid, info]) => `${gid} [${info.adv}]`)
      .join(' ');
    const cmapText = buildToUnicodeCmap(usedGids);

    addObj(5, '<< /Type /Font /Subtype /Type0 /BaseFont /NotoSansDevanagari /Encoding /Identity-H /DescendantFonts [6 0 R] /ToUnicode 8 0 R >>');
    addObj(
      6,
      `<< /Type /Font /Subtype /CIDFontType2 /BaseFont /NotoSansDevanagari /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor 7 0 R /DW 600 /W [${widths}] /CIDToGIDMap /Identity >>`
    );
    addObj(
      7,
      `<< /Type /FontDescriptor /FontName /NotoSansDevanagari /Flags 32 /FontBBox [${fontData.bbox.join(' ')}] /ItalicAngle 0 /Ascent ${fontData.ascent} /Descent ${fontData.descent} /CapHeight ${fontData.capHeight} /StemV 80 /FontFile2 ${basePageObj + pages.length * 2} 0 R >>`
    );
    addObj(8, `<< /Length ${Buffer.byteLength(cmapText, 'utf8')} >>\nstream\n${cmapText}\nendstream`);
  }

  pages.forEach((streamContent, idx) => {
    const pageObjNum = basePageObj + idx * 2;
    const streamObjNum = pageObjNum + 1;
    addObj(pageObjNum, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << ${fontDict} >> /Contents ${streamObjNum} 0 R >>`);
    addObj(streamObjNum, `<< /Length ${Buffer.byteLength(streamContent, 'utf8')} >>\nstream\n${streamContent}\nendstream`);
  });

  if (hasUnicodeFont) {
    const fontFileObjNum = basePageObj + pages.length * 2;
    const fontStream = Buffer.concat([
      Buffer.from(`<< /Filter /FlateDecode /Length ${fontData.compressedTtf.length} /Length1 ${fontData.rawLength} >>\nstream\n`, 'utf8'),
      fontData.compressedTtf,
      Buffer.from('\nendstream', 'utf8')
    ]);
    addObj(fontFileObjNum, fontStream);
  }

  const outChunks = [Buffer.from('%PDF-1.4\n%\xFF\xFF\xFF\xFF\n', 'latin1')];
  let bytePos = outChunks[0].length;
  const offsets = [0];

  for (const objBuf of objBuffers) {
    offsets.push(bytePos);
    outChunks.push(objBuf);
    bytePos += objBuf.length;
  }

  const totalObjs = objBuffers.length + 1;
  let xref = `xref\n0 ${totalObjs}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i++) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  xref += `trailer << /Size ${totalObjs} /Root 1 0 R >>\nstartxref\n${bytePos}\n%%EOF\n`;
  outChunks.push(Buffer.from(xref, 'utf8'));

  return Buffer.concat(outChunks);
}
