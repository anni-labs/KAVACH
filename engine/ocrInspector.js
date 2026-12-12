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
  const text = String(rawText || '').slice(0, 20000).replace(/\r/g, '');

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

function createAbortError(msg = 'OCR aborted') {
  const err = new Error(msg);
  err.status = 499;
  err.name = 'AbortError';
  return err;
}

async function runTesseractCliTsv(bytes, psm = '6', signal = null) {
  if (signal?.aborted) throw createAbortError();
  const bin = process.env.TESSERACT_BIN || 'tesseract';
  const tsv = await new Promise((resolve, reject) => {
    const proc = spawn(bin, ['stdin', 'stdout', '-l', 'eng', '--psm', String(psm), 'tsv'], {
      stdio: ['pipe', 'pipe', 'ignore'],
      windowsHide: true
    });
    let out = '';
    let settled = false;
    let termErr = null;
    let sigkillTimer = null;

    const killChild = (err) => {
      if (termErr || settled) return;
      termErr = err;
      try {
        proc.kill();
      } catch {}
      sigkillTimer = setTimeout(() => {
        try {
          proc.kill('SIGKILL');
        } catch {}
      }, 400);
      sigkillTimer.unref?.();
    };

    const onAbort = () => killChild(createAbortError('OCR aborted by client'));
    signal?.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => killChild(new Error('OCR timed out')), 12000);

    proc.stdout.on('data', (c) => {
      out += c.toString();
      if (out.length > 100000) {
        killChild(new Error('OCR output too large'));
      }
    });
    proc.on('error', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (sigkillTimer) clearTimeout(sigkillTimer);
      signal?.removeEventListener('abort', onAbort);
      reject(termErr || new Error('Tesseract CLI unavailable'));
    });
    proc.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (sigkillTimer) clearTimeout(sigkillTimer);
      signal?.removeEventListener('abort', onAbort);
      if (termErr) reject(termErr);
      else if (code === 0) resolve(out);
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

async function runTesseractJs(bytes, signal = null) {
  if (signal?.aborted) throw createAbortError();
  const { createWorker } = await import('tesseract.js');
  const worker = await createWorker('eng', 1, {
    cachePath: os.tmpdir(),
    logger: () => {}
  });
  let timer;
  let termErr = null;
  let terminating = null;

  const terminateWorker = (err) => {
    if (!termErr) termErr = err;
    if (!terminating) {
      terminating = worker.terminate().catch(() => {});
    }
    return terminating;
  };

  const onAbort = () => {
    terminateWorker(createAbortError('Tesseract.js OCR aborted'));
  };
  signal?.addEventListener('abort', onAbort, { once: true });

  try {
    const recPromise = worker.recognize(bytes);
    const guardPromise = new Promise((_, reject) => {
      timer = setTimeout(() => {
        terminateWorker(new Error('Tesseract.js OCR timed out')).finally(() => reject(termErr));
      }, 15000);
      signal?.addEventListener(
        'abort',
        () => {
          terminateWorker(createAbortError('Tesseract.js OCR aborted')).finally(() => reject(termErr));
        },
        { once: true }
      );
    });
    const res = await Promise.race([recPromise, guardPromise]);
    if (termErr) throw termErr;
    const conf = Number.isFinite(res?.data?.confidence) ? Math.round(res.data.confidence) : null;
    return { text: res?.data?.text || '', confidence: conf, engine: 'tesseract.js' };
  } catch (err) {
    await terminateWorker(err);
    throw termErr || err;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
    await worker.terminate().catch(() => {});
  }
}

async function runWinRtOcr(bytes, ext = '.png', signal = null) {
  if (signal?.aborted) throw createAbortError();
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
      let settled = false;
      let termErr = null;
      let sigkillTimer = null;

      const killChild = (err) => {
        if (termErr || settled) return;
        termErr = err;
        try {
          proc.kill();
        } catch {}
        sigkillTimer = setTimeout(() => {
          try {
            proc.kill('SIGKILL');
          } catch {}
        }, 400);
        sigkillTimer.unref?.();
      };

      const onAbort = () => killChild(createAbortError('WinRT OCR aborted'));
      signal?.addEventListener('abort', onAbort, { once: true });
      const timer = setTimeout(() => killChild(new Error('WinRT OCR timed out')), 15000);

      proc.stdout.on('data', (c) => {
        stdout += c.toString();
      });
      proc.stderr.on('data', (c) => {
        stderr += c.toString();
      });
      proc.on('error', () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (sigkillTimer) clearTimeout(sigkillTimer);
        signal?.removeEventListener('abort', onAbort);
        reject(termErr || new Error('PowerShell OCR launch failed'));
      });
      proc.on('close', (code) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (sigkillTimer) clearTimeout(sigkillTimer);
        signal?.removeEventListener('abort', onAbort);
        if (termErr) reject(termErr);
        else if (code === 0) resolve(stdout.trim());
        else reject(new Error(stderr.trim() || 'WinRT OCR failed'));
      });
    });
    return { text: out, confidence: null, engine: 'winrt-ocr' };
  } finally {
    await fs.rm(tmpFile, { force: true }).catch(() => {});
  }
}

function parseJpegDimensions(bytes) {
  // Parse JPEG Start Of Frame (SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15) markers
  let offset = 2;
  while (offset + 4 < bytes.length) {
    if (bytes[offset] !== 0xff) break;
    while (offset < bytes.length && bytes[offset] === 0xff) offset++;
    if (offset >= bytes.length) break;
    const marker = bytes[offset++];
    if (marker === 0xd8 || marker === 0xd9 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (offset + 2 > bytes.length) break;
    const segLen = bytes.readUInt16BE(offset);
    if (segLen < 2 || offset + segLen > bytes.length) break;
    const isSof =
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf);
    if (isSof && segLen >= 7) {
      const h = bytes.readUInt16BE(offset + 3);
      const w = bytes.readUInt16BE(offset + 5);
      return { w, h };
    }
    offset += segLen;
  }
  return null;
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
  } else if (ext === '.jpg' && bytes.length >= 4) {
    const dims = parseJpegDimensions(bytes);
    if (!dims || dims.w < 16 || dims.h < 16 || dims.w > 8000 || dims.h > 8000 || dims.w * dims.h > 25000000) {
      const err = new Error('JPEG dimensions missing or out of allowed safe bounds (16..8000 px)');
      err.status = 400;
      throw err;
    }
  }
}

export async function runReceiptOcr(bytes, ext = '.png', { signal = null } = {}) {
  if (signal?.aborted) throw createAbortError();
  validateImageBounds(bytes, ext);
  let ocrRes = null;

  if (hasTesseractCli()) {
    try {
      ocrRes = await runTesseractCliTsv(bytes, '6', signal);
      if (!signal?.aborted && (!ocrRes?.text || ocrRes.text.trim().length < 10)) {
        const altRes = await runTesseractCliTsv(bytes, '3', signal);
        if ((altRes?.text?.length || 0) > (ocrRes?.text?.length || 0)) {
          ocrRes = altRes;
        }
      }
    } catch (err) {
      if (err?.status === 499 || signal?.aborted) throw err;
      ocrRes = null;
    }
  }

  if (!ocrRes && !signal?.aborted) {
    try {
      ocrRes = await runTesseractJs(bytes, signal);
    } catch (err) {
      if (err?.status === 499 || signal?.aborted) throw err;
      ocrRes = null;
    }
  }

  if (!ocrRes && !signal?.aborted && process.platform === 'win32') {
    ocrRes = await runWinRtOcr(bytes, ext, signal);
  }

  if (signal?.aborted) throw createAbortError();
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
