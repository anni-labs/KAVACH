/**
 * Genuine Receipt OCR Engine
 * Priority order:
 * 1. Local Tesseract CLI (`TESSERACT_BIN` or `tesseract` on PATH) with TSV confidence parsing
 * 2. Optional `tesseract.js` WASM worker (if installed via npm)
 * 3. Built-in Windows WinRT `Windows.Media.Ocr.OcrEngine` (Windows 10/11)
 * Cleans up any temporary files in `finally`.
 */

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';

let cachedTesseractCliAvailable = null;

export function hasTesseractCli() {
  if (cachedTesseractCliAvailable !== null) return cachedTesseractCliAvailable;
  try {
    const res = spawnSync(process.env.TESSERACT_BIN || 'tesseract', ['--version'], { windowsHide: true });
    cachedTesseractCliAvailable = res.status === 0;
  } catch {
    cachedTesseractCliAvailable = false;
  }
  return cachedTesseractCliAvailable;
}

export async function getOcrCapabilities() {
  const cli = hasTesseractCli();
  let tesseractJs = false;
  try {
    await import('tesseract.js');
    tesseractJs = true;
  } catch {
    tesseractJs = false;
  }
  const winrt = process.platform === 'win32';
  return {
    available: cli || tesseractJs || winrt,
    engine: cli ? 'tesseract-cli' : tesseractJs ? 'tesseract.js' : winrt ? 'winrt-ocr' : 'unavailable',
    cli,
    tesseractJs,
    winrt
  };
}

export function extractReceiptFields(rawText) {
  const text = String(rawText || '').replace(/\r/g, '');

  const labeledNumericUtr = text.match(
    /\b(?:UTR|UPI\s*(?:transaction|reference|txn)\s*(?:ID|no\.?|number)?|RRN|Ref(?:erence)?\s*(?:ID|no\.?|number)?)\s*[:#-]?\s*(\d{4}[ \t-]?\d{4}[ \t-]?\d{4})\b/i
  )?.[1]?.replace(/[ \t-]+/g, '') || '';
  const labeledAlphaUtr = text.match(
    /\b(?:UTR|UPI\s*(?:transaction|reference|txn)\s*(?:ID|no\.?|number)?|RRN|Ref(?:erence)?\s*(?:ID|no\.?|number)?)\s*[:#-]?\s*([A-Z0-9]{10,18})\b/i
  )?.[1] || '';
  const alphaDigits = (labeledAlphaUtr.match(/\d/g) || []).length;
  const digit12spaced = text.match(/\b(\d{4}[ \t-]?\d{4}[ \t-]?\d{4})\b/)?.[1]?.replace(/[ \t-]+/g, '') || '';
  const utr =
    labeledNumericUtr ||
    (alphaDigits >= 6 ? labeledAlphaUtr : '') ||
    digit12spaced ||
    text.match(/\b(\d{12})\b/)?.[1] ||
    '';

  const amountStr =
    text.match(/(?:₹|INR|Rs\.?)[\s]*([\d,]+(?:\.\d{1,2})?)/i)?.[1] ||
    text.match(/(?:\bAmount|\bPaid|\bTotal|\bPayment\s+of)\s*[:\-]?\s*(?:[₹RsINR.?]*\s*)?([\d,]+(?:\.\d{1,2})?)/i)?.[1] ||
    '';
  const claimedAmount = amountStr ? Number(amountStr.replace(/,/g, '')) : null;

  const dateText =
    text.match(/\b(\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{2,4})\b/i)?.[1] ||
    '';
  const timeText = text.match(/\b(\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)?)\b/i)?.[1] || '';
  const timestampText = [dateText, timeText].filter(Boolean).join(' ');

  let paymentStatus = 'Unknown';
  if (/\b(failed|declined|unsuccessful|rejected|cancelled|canceled)\b/i.test(text)) paymentStatus = 'Failed';
  else if (/\b(pending|processing|in\s*progress|awaited)\b/i.test(text)) paymentStatus = 'Pending';
  else if (/\b(paid|completed|success|successful|debited|credited|settled)\b/i.test(text)) paymentStatus = 'Completed';

  const payeeVpa = text.match(/\b([a-zA-Z0-9._-]{2,}@[a-zA-Z0-9]{2,32})\b/)?.[1] || '';
  const payeeNameMatch = text.match(/(?:Paid\s*to|To|Receiver|Payee|Beneficiary)\s*[:\-]?\s*([A-Za-z][A-Za-z0-9 .&-]{2,45})/i);
  const payeeName = payeeNameMatch ? payeeNameMatch[1].trim() : '';

  return {
    utr,
    claimedAmount: Number.isFinite(claimedAmount) ? claimedAmount : null,
    dateText,
    timeText,
    timestampText,
    paymentStatus,
    payeeName,
    payeeVpa,
    rawSnippet: text.slice(0, 800)
  };
}

async function runTesseractCliTsv(bytes) {
  const bin = process.env.TESSERACT_BIN || 'tesseract';
  const tsv = await new Promise((resolve, reject) => {
    const proc = spawn(bin, ['stdin', 'stdout', '-l', 'eng', '--psm', '6', 'tsv'], {
      stdio: ['pipe', 'pipe', 'ignore'],
      windowsHide: true
    });
    let out = '';
    const timer = setTimeout(() => {
      proc.kill();
      reject(new Error('OCR timed out'));
    }, 12000);
    proc.stdout.on('data', (c) => {
      out += c.toString();
      if (out.length > 100000) {
        proc.kill();
        reject(new Error('OCR output too large'));
      }
    });
    proc.on('error', () => {
      clearTimeout(timer);
      reject(new Error('Tesseract CLI unavailable'));
    });
    proc.on('close', (code) => {
      clearTimeout(timer);
      if (code === 0) resolve(out);
      else reject(new Error('Tesseract CLI failed'));
    });
    proc.stdin.on('error', () => {});
    proc.stdin.end(bytes);
  });

  const lines = tsv.split('\n').slice(1);
  const words = [];
  const confs = [];
  for (const line of lines) {
    const cols = line.split('\t');
    if (cols.length >= 12) {
      const conf = Number(cols[10]);
      const word = cols[11]?.trim();
      if (word) words.push(word);
      if (Number.isFinite(conf) && conf >= 0) confs.push(conf);
    }
  }
  const avgConf = confs.length ? Math.round(confs.reduce((a, b) => a + b, 0) / confs.length) : null;
  return { text: words.join(' '), confidence: avgConf, engine: 'tesseract-cli' };
}

async function runTesseractJs(bytes) {
  const { createWorker } = await import('tesseract.js');
  const worker = await createWorker('eng', 1, {
    cachePath: os.tmpdir(),
    logger: () => {}
  });
  let timer;
  try {
    const res = await Promise.race([
      worker.recognize(bytes),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('Tesseract.js OCR timed out')), 15000);
      })
    ]);
    clearTimeout(timer);
    const conf = Number.isFinite(res?.data?.confidence) ? Math.round(res.data.confidence) : null;
    return { text: res?.data?.text || '', confidence: conf, engine: 'tesseract.js' };
  } finally {
    clearTimeout(timer);
    await worker.terminate().catch(() => {});
  }
}

async function runWinRtOcr(bytes, ext = '.png') {
  if (process.platform !== 'win32') throw new Error('WinRT OCR unavailable on non-Windows OS');
  const tmpFile = path.join(os.tmpdir(), `kavach-ocr-${randomUUID()}${ext}`);
  await fs.writeFile(tmpFile, bytes);

  const psScript = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
[Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime] | Out-Null
[Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime] | Out-Null
[Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime] | Out-Null
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.IsGenericMethod })[0]
function Await($WinRtTask, $ResultType) {
  $netTask = $asTaskGeneric.MakeGenericMethod($ResultType).Invoke($null, @($WinRtTask))
  $netTask.Wait(-1) | Out-Null
  return $netTask.Result
}
$file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($env:KAVACH_OCR_FILE)) ([Windows.Storage.StorageFile])
$stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
try {
  $decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
  $bitmap = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
  $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
  if (-not $engine) { throw 'No OCR language pack available' }
  $ocrResult = Await ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
  Write-Output $ocrResult.Text
} finally {
  $stream.Dispose()
}
`;

  try {
    const out = await new Promise((resolve, reject) => {
      const proc = spawn('powershell', ['-NoProfile', '-NonInteractive', '-Command', psScript], {
        env: { ...process.env, KAVACH_OCR_FILE: tmpFile },
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true
      });
      let stdout = '';
      let stderr = '';
      const timer = setTimeout(() => {
        proc.kill();
        reject(new Error('WinRT OCR timed out'));
      }, 15000);
      proc.stdout.on('data', (c) => {
        stdout += c.toString();
      });
      proc.stderr.on('data', (c) => {
        stderr += c.toString();
      });
      proc.on('error', () => {
        clearTimeout(timer);
        reject(new Error('PowerShell OCR launch failed'));
      });
      proc.on('close', (code) => {
        clearTimeout(timer);
        if (code === 0) resolve(stdout.trim());
        else reject(new Error(stderr.trim() || 'WinRT OCR failed'));
      });
    });
    return { text: out, confidence: null, engine: 'winrt-ocr' };
  } finally {
    await fs.rm(tmpFile, { force: true }).catch(() => {});
  }
}

function validateImageBounds(bytes, ext) {
  if (ext === '.png' && bytes.length >= 24) {
    const w = bytes.readUInt32BE(16);
    const h = bytes.readUInt32BE(20);
    if (w < 16 || h < 16 || w > 8000 || h > 8000 || w * h > 25000000) {
      const err = new Error('PNG dimensions out of allowed safe bounds (16..8000 px)');
      err.status = 400;
      throw err;
    }
  }
}

export async function runReceiptOcr(bytes, ext = '.png') {
  validateImageBounds(bytes, ext);
  let ocrRes = null;

  if (hasTesseractCli()) {
    try {
      ocrRes = await runTesseractCliTsv(bytes);
    } catch {
      ocrRes = null;
    }
  }

  if (!ocrRes) {
    try {
      ocrRes = await runTesseractJs(bytes);
    } catch {
      ocrRes = null;
    }
  }

  if (!ocrRes && process.platform === 'win32') {
    ocrRes = await runWinRtOcr(bytes, ext);
  }

  if (!ocrRes) {
    const err = new Error('Local OCR engine unavailable (install Tesseract OCR or tesseract.js)');
    err.status = 503;
    throw err;
  }

  const fields = extractReceiptFields(ocrRes.text);
  return {
    ...fields,
    ocrConfidence: ocrRes.confidence,
    ocrEngine: ocrRes.engine,
    ocrStatus: 'read'
  };
}
