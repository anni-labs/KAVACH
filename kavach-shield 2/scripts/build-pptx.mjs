import fs from 'node:fs/promises';
import path from 'node:path';
import { deflateRawSync, crc32 } from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const WORK_DIR = path.join(ROOT, '.pptx_build');
const OUT_PPTX = path.join(ROOT, 'public', 'KAVACH_SnowCode_Pitch.pptx');

function escXml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

const SLIDES = [
  {
    kicker: 'SNOWCODE HACKATHON  •  TRACK #3 CYBERSECURITY & DEEPFAKES',
    title: 'KAVACH v2.0 — PRE-PAYMENT & DEEPFAKE DEFENSE',
    subtitle: 'Multilingual Scam Detection, Genuine Receipt OCR, Pretrained CPU Voice Deepfake Model & SQLite Family Shield',
    bullets: [
      'Protects elderly & first-time digital users across English, Hindi, Marathi & Hinglish.',
      'Screens UPI Collect traps, phishing URLs, Digital Arrest transcripts, payment receipts & voice clips honestly.',
      'Privacy-first local processing with explicit consent gates for optional external AI & reputation lookups.'
    ],
    highlight: 'HONEST SECURITY DESIGN: Never fabricates authenticity probabilities or guarantees safety on unverified inputs.'
  },
  {
    kicker: '01 / THE PROBLEM',
    title: 'WHY BASIC CHECKERS FAIL REAL VICTIMS',
    subtitle: 'Digital Arrest, UPI Collect Traps, Courier/Student Scams & Tampered Screenshots',
    bullets: [
      'Victims panic mid-call or scan QR codes believing they will RECEIVE money after entering their UPI PIN.',
      'Scammers show fake payment screenshots with forged status, future dates, or synthetic 12-digit UTRs.',
      'Black-box AI wrappers leak sensitive phone numbers/OTPs to external APIs without redaction or consent.'
    ],
    highlight: 'CORE SHIFT: Screen risks pre-payment locally, redact PII, and escalate transparently to Family Guardians.'
  },
  {
    kicker: '02 / FOUR-LAYER DEFENSE',
    title: 'MULTIMODAL THREAT SCREENING PIPELINE',
    subtitle: 'Offline NLP, NPCI URI Parsing, Receipt OCR Consistency & CPU Audio Deepfake Inference',
    bullets: [
      'Layer 1 — Multilingual NLP + URL Structure: Detects 10+ scam vectors without ever fetching submitted links.',
      'Layer 2 — UPI Pre-Payment Guard: Strict URI validation, Collect/Cashback trap detection, and Demo Safety Countdown.',
      'Layer 3 — Screenshot OCR & Consistency: Orientation/blur assessment + Tesseract/WinRT extraction of UTR, amount, date & status.',
      'Layer 4 — CPU Voice Deepfake Model: Optional MIT-licensed Wav2Vec2 ONNX classifier with strict quality gating & inconclusive states.'
    ],
    highlight: 'TARGET: Practical, Windows-compatible protection usable without paid API keys.'
  },
  {
    kicker: '03 / SECURITY & PRIVACY ARCHITECTURE',
    title: 'BUILT TO WITHSTAND CYBERSECURITY REVIEW',
    subtitle: 'SQLite Session Persistence, Strict CSP, CSRF Defense & Redacted Telemetry',
    bullets: [
      'SQLite (node:sqlite): Isolated sessions, consent-paired Family Guardian tokens, moderated Radar reports & opt-in redacted scan history.',
      'HTTP Hardening: Strict script-src CSP, SameSite=Strict HttpOnly cookies, same-origin CSRF checks, prototype-pollution stripping & rate limits.',
      'Privacy Control Center: Local-only default; explicit consent + PII redaction before Gemini or Safe Browsing queries.'
    ],
    highlight: 'INCIDENT RESPONSE: Generates downloadable JSON & printable PDF 1930 preparation dossiers.'
  },
  {
    kicker: '04 / SYSTEM STACK',
    title: 'MODULAR ZERO-BLOAT ARCHITECTURE',
    subtitle: 'Node.js 20+ REST API + SQLite Store + Electric Yellow & Cobalt 3D Cyber HUD',
    bullets: [
      'Frontend HUD (public/): Electric Yellow #FFE100 + Cobalt #0057FF 3D Acrylic Shield, 12-card 3D Threat Ring, live system status indicators.',
      'Security Engines (engine/): scamAnalyzer, urlInspector, upiGuard, ocrInspector, audioDeepfakeModel, deepfakeInspector, fraudGym, pdfReport.',
      'Persistence (db/): SQLite tables for sessions, pairings, alerts, moderated radar, redacted history & Fraud Gym XP.',
      'Verified Quality: Retained 27 baseline tests + expanded v2.0 regression, security & headless browser checks.'
    ],
    highlight: 'PRODUCTION PATH: Integrates cleanly as a pre-payment SDK for UPI apps and telecom screening.'
  },
  {
    kicker: '05 / LIVE STAGE DEMO',
    title: '3-MINUTE WALKTHROUGH',
    subtitle: 'Every control runs locally with real engines and clear demo boundaries',
    bullets: [
      '0:00–0:50  Unified Engine + 44+ Threat Examples: Screen Digital Arrest, Courier, Student & Legit alerts; inspect SSE Guardian alert.',
      '0:50–1:40  UPI Guard: Test Amazon ₹4,999 Collect trap + Demo Safety Countdown & Consent-Paired Guardian Console.',
      '1:40–2:20  Flagship Receipt OCR & Audio Deepfake: Preview screenshot, blur check, OCR fields & honest model/inconclusive output.',
      '2:20–3:00  Privacy Control Center, Redacted History, 8-Scenario Fraud Gym & 1-Click PDF 1930 Dossier.'
    ],
    highlight: 'TRANSPARENCY: Clear labels distinguish illustrative demo records & demo holds from live banking controls.'
  },
  {
    kicker: '06 / TEAM SPLIT & MAINTAINABILITY',
    title: 'CLEAR OWNERSHIP ACROSS ALL 4 TEAMMATES',
    subtitle: 'Clean separation of UI, engines, security/SQLite backend, and QA/demo',
    bullets: [
      'Member 1 — Frontend & Cyber HUD: 3D hardware shield, Receipt canvas preprocessing, Privacy Center & Guardian UI.',
      'Member 2 — AI, OCR & NLP Engines: Multilingual rules, Tesseract/WinRT OCR pipeline & Wav2Vec2 ONNX classifier.',
      'Member 3 — Backend AppSec & SQLite: Node server, CSRF/CSP/rate limits, SQLite schema & security regression tests.',
      'Member 4 — Pitch, Fraud Gym & QA: 44+ synthetic threat dataset, 8 Fraud Gym scenarios, PDF dossier & stage demo.'
    ],
    highlight: 'READY TO SUBMIT: Interactive web deck (/pitch.html) + pure-Node .pptx builder included.'
  },
  {
    kicker: '07 / IMPACT & ROADMAP',
    title: 'PROTECTING INDIA’S NEXT 500M DIGITAL USERS',
    subtitle: 'Offline-first core + B2C family shield + B2B FinTech SDK path',
    bullets: [
      'Offline-First Core: Runs without external API keys on any Windows/Linux/macOS laptop.',
      'Optional Enhancements: User-consented Gemini explanations, Safe Browsing v4 lookup & cached Wav2Vec2 CPU weights.',
      'Next Milestones: Multilingual Hindi/Marathi fine-tuned voice anti-spoofing dataset & native Android accessibility service.'
    ],
    highlight: 'KAVACH v2.0 — Genuine Cybersecurity Defense Before Money Leaves.'
  }
];

function buildSlideXml(slide, idx) {
  const bulletsXml = slide.bullets
    .map(
      (b) => `
      <a:p>
        <a:pPr marL="285750" indent="-285750" algn="l">
          <a:spcBef><a:spcPts val="800"/></a:spcBef>
          <a:buFont typeface="Arial"/>
          <a:buChar char="▸"/>
        </a:pPr>
        <a:r>
          <a:rPr lang="en-US" sz="1800" dirty="0">
            <a:solidFill><a:srgbClr val="EAE6DF"/></a:solidFill>
            <a:latin typeface="Calibri"/>
          </a:rPr>
          <a:t>${escXml(b)}</a:t>
        </a:r>
      </a:p>`
    )
    .join('');

  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
       xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
       xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld>
    <p:bg>
      <p:bgPr>
        <a:solidFill><a:srgbClr val="060605"/></a:solidFill>
        <a:effectLst/>
      </p:bgPr>
    </p:bg>
    <p:spTree>
      <p:nvGrpSpPr>
        <p:cNvPr id="1" name=""/>
        <p:cNvGrpSpPr/>
        <p:nvPr/>
      </p:nvGrpSpPr>
      <p:grpSpPr>
        <a:xfrm>
          <a:off x="0" y="0"/><a:ext cx="0" cy="0"/>
          <a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/>
        </a:xfrm>
      </p:grpSpPr>

      <!-- Top Amber Accent Line -->
      <p:sp>
        <p:nvSpPr><p:cNvPr id="2" name="TopAccent"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="0" y="0"/><a:ext cx="12192000" cy="54000"/></a:xfrm>
          <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
          <a:solidFill><a:srgbClr val="FFB000"/></a:solidFill>
        </p:spPr>
      </p:sp>

      <!-- Kicker Badge -->
      <p:sp>
        <p:nvSpPr><p:cNvPr id="3" name="Kicker"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="685800" y="420000"/><a:ext cx="10820400" cy="360000"/></a:xfrm>
          <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
          <a:noFill/>
        </p:spPr>
        <p:txBody>
          <a:bodyPr wrap="square"/>
          <a:lstStyle/>
          <a:p>
            <a:r>
              <a:rPr lang="en-US" sz="1300" b="1" dirty="0">
                <a:solidFill><a:srgbClr val="FFB000"/></a:solidFill>
                <a:latin typeface="Calibri"/>
              </a:rPr>
              <a:t>${escXml(slide.kicker)}</a:t>
            </a:r>
          </a:p>
        </p:txBody>
      </p:sp>

      <!-- Title -->
      <p:sp>
        <p:nvSpPr><p:cNvPr id="4" name="Title"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="685800" y="820000"/><a:ext cx="10820400" cy="900000"/></a:xfrm>
          <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
          <a:noFill/>
        </p:spPr>
        <p:txBody>
          <a:bodyPr wrap="square"/>
          <a:lstStyle/>
          <a:p>
            <a:r>
              <a:rPr lang="en-US" sz="3200" b="1" dirty="0">
                <a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill>
                <a:latin typeface="Calibri"/>
              </a:rPr>
              <a:t>${escXml(slide.title)}</a:t>
            </a:r>
          </a:p>
        </p:txBody>
      </p:sp>

      <!-- Subtitle -->
      <p:sp>
        <p:nvSpPr><p:cNvPr id="5" name="Subtitle"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="685800" y="1700000"/><a:ext cx="10820400" cy="480000"/></a:xfrm>
          <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
          <a:noFill/>
        </p:spPr>
        <p:txBody>
          <a:bodyPr wrap="square"/>
          <a:lstStyle/>
          <a:p>
            <a:r>
              <a:rPr lang="en-US" sz="1700" dirty="0">
                <a:solidFill><a:srgbClr val="FFD985"/></a:solidFill>
                <a:latin typeface="Calibri"/>
              </a:rPr>
              <a:t>${escXml(slide.subtitle)}</a:t>
            </a:r>
          </a:p>
        </p:txBody>
      </p:sp>

      <!-- Glass Content Box -->
      <p:sp>
        <p:nvSpPr><p:cNvPr id="6" name="ContentCard"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="685800" y="2320000"/><a:ext cx="10820400" cy="3120000"/></a:xfrm>
          <a:prstGeom prst="roundRect"><a:avLst><a:gd name="adj" fmla="val 4000"/></a:avLst></a:prstGeom>
          <a:solidFill><a:srgbClr val="12100D"/></a:solidFill>
          <a:ln w="19050"><a:solidFill><a:srgbClr val="4A3610"/></a:solidFill></a:ln>
        </p:spPr>
        <p:txBody>
          <a:bodyPr wrap="square" lIns="280000" rIns="280000" tIns="220000" bIns="200000"/>
          <a:lstStyle/>
          ${bulletsXml}
        </p:txBody>
      </p:sp>

      <!-- Bottom Highlight Pill -->
      <p:sp>
        <p:nvSpPr><p:cNvPr id="7" name="HighlightBar"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="685800" y="5660000"/><a:ext cx="10820400" cy="640000"/></a:xfrm>
          <a:prstGeom prst="roundRect"><a:avLst><a:gd name="adj" fmla="val 12000"/></a:avLst></a:prstGeom>
          <a:solidFill><a:srgbClr val="211707"/></a:solidFill>
          <a:ln w="19050"><a:solidFill><a:srgbClr val="FFB000"/></a:solidFill></a:ln>
        </p:spPr>
        <p:txBody>
          <a:bodyPr wrap="square" anchor="ctr" lIns="240000" rIns="240000"/>
          <a:lstStyle/>
          <a:p>
            <a:r>
              <a:rPr lang="en-US" sz="1500" b="1" dirty="0">
                <a:solidFill><a:srgbClr val="FFD985"/></a:solidFill>
                <a:latin typeface="Calibri"/>
              </a:rPr>
              <a:t>${escXml(slide.highlight)}</a:t>
            </a:r>
          </a:p>
        </p:txBody>
      </p:sp>

      <!-- Footer Slide Number -->
      <p:sp>
        <p:nvSpPr><p:cNvPr id="8" name="Footer"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="685800" y="6440000"/><a:ext cx="10820400" cy="280000"/></a:xfrm>
          <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
          <a:noFill/>
        </p:spPr>
        <p:txBody>
          <a:bodyPr wrap="square"/>
          <a:lstStyle/>
          <a:p>
            <a:pPr algn="r"/>
            <a:r>
              <a:rPr lang="en-US" sz="1100" dirty="0">
                <a:solidFill><a:srgbClr val="8C857B"/></a:solidFill>
                <a:latin typeface="Calibri"/>
              </a:rPr>
              <a:t>KAVACH SHIELD  •  SNOWCODE HACKATHON  •  SLIDE ${idx + 1} / ${SLIDES.length}</a:t>
            </a:r>
          </a:p>
        </p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
  <p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>
</p:sld>`;
}

async function main() {
  await fs.rm(WORK_DIR, { recursive: true, force: true });
  await fs.mkdir(path.join(WORK_DIR, '_rels'), { recursive: true });
  await fs.mkdir(path.join(WORK_DIR, 'ppt', '_rels'), { recursive: true });
  await fs.mkdir(path.join(WORK_DIR, 'ppt', 'slides', '_rels'), { recursive: true });
  await fs.mkdir(path.join(WORK_DIR, 'ppt', 'slideLayouts', '_rels'), { recursive: true });
  await fs.mkdir(path.join(WORK_DIR, 'ppt', 'slideMasters', '_rels'), { recursive: true });
  await fs.mkdir(path.join(WORK_DIR, 'ppt', 'theme'), { recursive: true });

  const slideOverrides = SLIDES.map(
    (_, i) => `<Override PartName="/ppt/slides/slide${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>`
  ).join('\n  ');

  await fs.writeFile(
    path.join(WORK_DIR, '[Content_Types].xml'),
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/>
  <Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>
  <Override PartName="/ppt/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>
  ${slideOverrides}
</Types>`
  );

  await fs.writeFile(
    path.join(WORK_DIR, '_rels', '.rels'),
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>`
  );

  const presSlideRels = SLIDES.map(
    (_, i) => `<Relationship Id="rId${i + 2}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide${i + 1}.xml"/>`
  ).join('\n  ');

  await fs.writeFile(
    path.join(WORK_DIR, 'ppt', '_rels', 'presentation.xml.rels'),
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="slideMasters/slideMaster1.xml"/>
  ${presSlideRels}
</Relationships>`
  );

  const sldIds = SLIDES.map((_, i) => `<p:sldId id="${256 + i}" r:id="rId${i + 2}"/>`).join('\n    ');
  await fs.writeFile(
    path.join(WORK_DIR, 'ppt', 'presentation.xml'),
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
                xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
                xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:sldMasterIdLst>
    <p:sldMasterId id="2147483648" r:id="rId1"/>
  </p:sldMasterIdLst>
  <p:sldIdLst>
    ${sldIds}
  </p:sldIdLst>
  <p:sldSz cx="12192000" cy="6858000"/>
  <p:notesSz cx="6858000" cy="9144000"/>
</p:presentation>`
  );

  await fs.writeFile(
    path.join(WORK_DIR, 'ppt', 'theme', 'theme1.xml'),
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="KavachObsidian">
  <a:themeElements>
    <a:clrScheme name="Kavach">
      <a:dk1><a:srgbClr val="060605"/></a:dk1>
      <a:lt1><a:srgbClr val="FFFFFF"/></a:lt1>
      <a:dk2><a:srgbClr val="12100D"/></a:dk2>
      <a:lt2><a:srgbClr val="EAE6DF"/></a:lt2>
      <a:accent1><a:srgbClr val="FFB000"/></a:accent1>
      <a:accent2><a:srgbClr val="FFD985"/></a:accent2>
      <a:accent3><a:srgbClr val="FF7700"/></a:accent3>
      <a:accent4><a:srgbClr val="34D399"/></a:accent4>
      <a:accent5><a:srgbClr val="FF4D4D"/></a:accent5>
      <a:accent6><a:srgbClr val="A4A099"/></a:accent6>
      <a:hlink><a:srgbClr val="FFB000"/></a:hlink>
      <a:folHlink><a:srgbClr val="FFD985"/></a:folHlink>
    </a:clrScheme>
    <a:fontScheme name="KavachFonts">
      <a:majorFont><a:latin typeface="Calibri"/><a:ea typeface=""/><a:cs typeface=""/></a:majorFont>
      <a:minorFont><a:latin typeface="Calibri"/><a:ea typeface=""/><a:cs typeface=""/></a:minorFont>
    </a:fontScheme>
    <a:fmtScheme name="KavachFmt">
      <a:fillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:fillStyleLst>
      <a:lnStyleLst><a:ln w="9525"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln><a:ln w="19050"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln><a:ln w="28575"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln></a:lnStyleLst>
      <a:effectStyleLst><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle></a:effectStyleLst>
      <a:bgFillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:bgFillStyleLst>
    </a:fmtScheme>
  </a:themeElements>
</a:theme>`
  );

  await fs.writeFile(
    path.join(WORK_DIR, 'ppt', 'slideMasters', '_rels', 'slideMaster1.xml.rels'),
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="../theme/theme1.xml"/>
</Relationships>`
  );

  await fs.writeFile(
    path.join(WORK_DIR, 'ppt', 'slideMasters', 'slideMaster1.xml'),
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sldMaster xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
               xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
               xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>
  <p:clrMap bg1="dk1" tx1="lt1" bg2="dk2" tx2="lt2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6"/>
  <p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst>
</p:sldMaster>`
  );

  await fs.writeFile(
    path.join(WORK_DIR, 'ppt', 'slideLayouts', '_rels', 'slideLayout1.xml.rels'),
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="../slideMasters/slideMaster1.xml"/>
</Relationships>`
  );

  await fs.writeFile(
    path.join(WORK_DIR, 'ppt', 'slideLayouts', 'slideLayout1.xml'),
    `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sldLayout xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
               xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
               xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
               type="blank">
  <p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>
</p:sldLayout>`
  );

  for (let i = 0; i < SLIDES.length; i++) {
    await fs.writeFile(
      path.join(WORK_DIR, 'ppt', 'slides', `_rels`, `slide${i + 1}.xml.rels`),
      `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>
</Relationships>`
    );
    await fs.writeFile(
      path.join(WORK_DIR, 'ppt', 'slides', `slide${i + 1}.xml`),
      buildSlideXml(SLIDES[i], i)
    );
  }

  await fs.rm(OUT_PPTX, { force: true });
  await writeDirectoryZip(WORK_DIR, OUT_PPTX);
  await fs.rm(WORK_DIR, { recursive: true, force: true });

  console.log(`Generated ${OUT_PPTX} (${SLIDES.length} slides)`);
}

async function collectFiles(dir, base = dir) {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectFiles(full, base)));
    } else {
      files.push({
        fullPath: full,
        relPath: path.relative(base, full).replace(/\\/g, '/')
      });
    }
  }
  return files;
}

async function writeDirectoryZip(sourceDir, outFile) {
  const entries = await collectFiles(sourceDir);
  const localChunks = [];
  const centralChunks = [];
  let offset = 0;

  for (const item of entries) {
    const raw = await fs.readFile(item.fullPath);
    const compressed = deflateRawSync(raw);
    const crc = crc32(raw) >>> 0;
    const nameBuf = Buffer.from(item.relPath, 'utf8');

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(8, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(raw.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localChunks.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0, 8);
    centralHeader.writeUInt16LE(8, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(raw.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralChunks.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDir = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  await fs.writeFile(outFile, Buffer.concat([...localChunks, centralDir, eocd]));
}

main();
