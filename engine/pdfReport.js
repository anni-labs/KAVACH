/**
 * Pure Node.js zero-dependency PDF 1.4 Incident Report Generator
 * Supports redacted exports by default, multi-page pagination, and
 * readable Latin transliteration of Hindi/Marathi Devanagari text and INR symbols.
 */

import { redactSensitiveData } from '../db/privacy.js';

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

function escapePdfOpsText(str) {
  return normalizePdfText(str)
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrapLines(text, maxChars = 78) {
  const normalized = normalizePdfText(text);
  const words = normalized.split(/\s+/);
  const lines = [];
  let cur = '';
  for (const w of words) {
    if (!w) continue;
    if ((cur + ' ' + w).trim().length > maxChars) {
      if (cur) lines.push(cur);
      cur = w;
    } else {
      cur = (cur + ' ' + w).trim();
    }
  }
  if (cur) lines.push(cur);
  return lines.length ? lines : [''];
}

export function buildIncidentPdf(packet, { redact = true } = {}) {
  const safeIds = (packet.suspectIdentifiers || []).map((id) => (redact ? redactSensitiveData(id) : String(id)));
  const safeSummary = redact
    ? redactSensitiveData(packet.evidenceSummary || 'No summary supplied.')
    : String(packet.evidenceSummary || 'No summary supplied.');
  const safeCategory = redact
    ? redactSensitiveData(packet.category || 'Not supplied')
    : String(packet.category || 'Not supplied');

  const lines = [
    { text: 'KAVACH SHIELD v3.0 - CYBERCRIME HELPLINE 1930 EVIDENCE PACKET', size: 13, bold: true },
    { text: `Reference ID: ${packet.referenceId || 'N/A'}`, size: 10 },
    { text: `Generated At: ${packet.generatedAt || new Date().toISOString()}`, size: 10 },
    { text: `Helpline: ${packet.helpline || '1930 / cybercrime.gov.in'}`, size: 10 },
    { text: `Privacy Mode: ${redact ? 'REDACTED BY DEFAULT (PII/Financial IDs masked)' : 'UNREDACTED (User requested)'}`, size: 9, bold: true },
    { text: '--------------------------------------------------------------------------', size: 10 },
    ...wrapLines(`Category: ${safeCategory}`, 74).map((l) => ({ text: l, size: 11, bold: true })),
    { text: `Risk Score: ${packet.riskScore !== null && packet.riskScore !== undefined ? `${packet.riskScore}/100` : 'Not assessed'}`, size: 11 },
    ...wrapLines(`Suspect Identifiers: ${safeIds.join(', ') || 'None supplied'}`, 76).map((l) => ({ text: l, size: 10 })),
    { text: ' ', size: 8 },
    { text: 'Evidence Summary (Hindi/Marathi transliterated if non-Latin; JSON holds UTF-8):', size: 10, bold: true },
    ...wrapLines(safeSummary, 78).map((l) => ({ text: l, size: 10 })),
    { text: ' ', size: 8 },
    { text: 'Immediate Golden Hour Steps:', size: 11, bold: true },
    ...(packet.immediateSteps || []).flatMap((s, i) =>
      wrapLines(`${i + 1}. ${s}`, 76).map((l) => ({ text: l, size: 10 }))
    ),
    { text: ' ', size: 8 },
    { text: 'NOTICE: Local preparation packet only; not automatically submitted to law enforcement.', size: 9 }
  ];

  // Multi-page layout pagination
  const pages = [];
  let currentOps = ['BT'];
  let y = 760;

  for (const item of lines) {
    if (y < 60) {
      currentOps.push('ET');
      pages.push(currentOps.join('\n'));
      currentOps = ['BT'];
      y = 760;
    }
    const font = item.bold ? '/F2' : '/F1';
    currentOps.push(`${font} ${item.size} Tf`);
    currentOps.push(`1 0 0 1 48 ${y} Tm`);
    currentOps.push(`(${escapePdfOpsText(item.text)}) Tj`);
    y -= item.size + 6;
  }
  currentOps.push('ET');
  pages.push(currentOps.join('\n'));

  // Build PDF object table: 1=Catalog, 2=Pages, 3=Helvetica, 4=Helvetica-Bold, then pairs of Page + Stream
  const pageObjNums = pages.map((_, idx) => 5 + idx * 2);
  const objects = [
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
    `2 0 obj << /Type /Pages /Kids [${pageObjNums.map((n) => `${n} 0 R`).join(' ')}] /Count ${pages.length} >> endobj`,
    '3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj',
    '4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> endobj'
  ];

  pages.forEach((streamContent, idx) => {
    const pageObjNum = 5 + idx * 2;
    const streamObjNum = pageObjNum + 1;
    objects.push(
      `${pageObjNum} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${streamObjNum} 0 R >> endobj`
    );
    objects.push(
      `${streamObjNum} 0 obj << /Length ${Buffer.byteLength(streamContent, 'utf8')} >>\nstream\n${streamContent}\nendstream\nendobj`
    );
  });

  let pdf = '%PDF-1.4\n';
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(pdf, 'utf8'));
    pdf += obj + '\n';
  }
  const xrefOffset = Buffer.byteLength(pdf, 'utf8');
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer << /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return Buffer.from(pdf, 'utf8');
}
