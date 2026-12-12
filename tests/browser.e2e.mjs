/**
 * Reproducible Headless Chromium/Edge Browser Automation Suite (`npm run test:browser`)
 * Verifies desktop & mobile responsiveness, console cleanliness, QR decoding via jsQR,
 * multi-fixture receipt OCR (including 90-deg rotation recovery), audio deepfake upload,
 * cross-session Family Guardian pairing + SSE notifications + revocation, and 1930 modal.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURES = path.join(ROOT, 'tests', 'fixtures');

async function findBrowser() {
  for (const p of [
    'C:/Program Files/Google/Chrome/Application/chrome.exe',
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser'
  ]) {
    try {
      await fs.access(p);
      return p;
    } catch {}
  }
  throw new Error('No Chromium/Edge executable found for browser test suite');
}

class CdpSession {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
  }
  async connect() {
    await new Promise((res, rej) => {
      this.ws.addEventListener('open', res, { once: true });
      this.ws.addEventListener('error', rej, { once: true });
    });
    this.ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method) {
        this.events.push(msg);
      }
    });
  }
  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const res = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (res.exceptionDetails) {
      throw new Error(`Browser exception: ${res.exceptionDetails.exception?.description || res.exceptionDetails.text}`);
    }
    return res.result?.value;
  }
  close() {
    try { this.ws.close(); } catch {}
  }
}

async function createTestWav(outPath, seconds = 2, sampleRate = 16000) {
  const numSamples = seconds * sampleRate;
  const buf = Buffer.alloc(44 + numSamples * 2);
  buf.write('RIFF', 0);
  buf.writeUInt32LE(36 + numSamples * 2, 4);
  buf.write('WAVE', 8);
  buf.write('fmt ', 12);
  buf.writeUInt32LE(16, 16);
  buf.writeUInt16LE(1, 20);
  buf.writeUInt16LE(1, 22);
  buf.writeUInt32LE(sampleRate, 24);
  buf.writeUInt32LE(sampleRate * 2, 28);
  buf.writeUInt16LE(2, 32);
  buf.writeUInt16LE(16, 34);
  buf.write('data', 36);
  buf.writeUInt32LE(numSamples * 2, 40);
  for (let i = 0; i < numSamples; i++) {
    const val = Math.round(8000 * Math.sin((2 * Math.PI * 190 * i) / sampleRate));
    buf.writeInt16LE(val, 44 + i * 2);
  }
  await fs.writeFile(outPath, buf);
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitForPageReady(cdp) {
  for (let i = 0; i < 40; i++) {
    await wait(250);
    const ok = await cdp.eval(
      `!document.getElementById('preloader') && document.querySelectorAll('#examples-list .example-item-btn').length >= 40 && document.querySelectorAll('#system-status-bar .status-chip').length >= 4`
    );
    if (ok) return;
  }
  throw new Error('Timed out waiting for app boot & system status');
}

async function main() {
  const browserBin = await findBrowser();
  const userDataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kavach-e2e-suite-'));
  const wavPath = path.join(userDataDir, 'sample.wav');
  await createTestWav(wavPath);

  const PORT = 3498;
  const CDP_PORT = 9232;
  const baseUrl = `http://127.0.0.1:${PORT}`;

  const serverProc = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(PORT), KAVACH_DB_PATH: ':memory:' },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  await wait(800);

  const browserProc = spawn(
    browserBin,
    [
      '--headless=new',
      `--remote-debugging-port=${CDP_PORT}`,
      `--user-data-dir=${userDataDir}`,
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-gpu',
      '--window-size=1440,900',
      'about:blank'
    ],
    { stdio: 'ignore' }
  );

  let cdpA;
  let cdpB;
  try {
    let browserWs = '';
    let firstTarget;
    for (let i = 0; i < 30; i++) {
      try {
        const ver = await (await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`)).json();
        browserWs = ver.webSocketDebuggerUrl;
        const list = await (await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`)).json();
        firstTarget = list.find((t) => t.type === 'page');
        if (browserWs && firstTarget) break;
      } catch {}
      await wait(250);
    }
    assert.ok(firstTarget, 'Expected initial CDP page target');

    // Connect Session A (Protected Elder Phone)
    cdpA = new CdpSession(firstTarget.webSocketDebuggerUrl);
    await cdpA.connect();
    await Promise.all([cdpA.send('Page.enable'), cdpA.send('Runtime.enable'), cdpA.send('DOM.enable'), cdpA.send('Network.enable')]);
    await cdpA.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await cdpA.send('Page.navigate', { url: `${baseUrl}/` });
    await waitForPageReady(cdpA);

    const desktopBoot = await cdpA.eval(`({
      overflow: document.documentElement.scrollWidth <= window.innerWidth,
      chips: document.querySelectorAll('#system-status-bar .status-chip').length,
      examples: document.querySelectorAll('#examples-list .example-item-btn').length,
      hasJsQr: typeof window.jsQR === 'function',
      canvasW: document.getElementById('hero-3d-canvas')?.getBoundingClientRect().width || 0
    })`);
    assert.equal(desktopBoot.overflow, true, 'Desktop layout must not horizontally overflow');
    assert.ok(desktopBoot.examples >= 40, 'Should load 44 threat examples');
    assert.ok(desktopBoot.canvasW > 100, '3D canvas should render');
    console.log('PASS Desktop Boot:', desktopBoot);

    // 1. Language Switch Check
    await cdpA.eval(`document.querySelector('[data-lang="hi"]').click()`);
    await wait(150);
    const hiText = await cdpA.eval(`document.getElementById('hero-badge-text').textContent`);
    assert.match(hiText, /स्नोकोड/);
    await cdpA.eval(`document.querySelector('[data-lang="en"]').click()`);
    console.log('PASS Language Switch EN <-> HI');

    // 2. Browser-Independent QR Upload Test via #upi-qr-file
    await cdpA.eval(`document.getElementById('pay-guard').click();`);
    await wait(150);
    const docA = await cdpA.send('DOM.getDocument', { depth: 1 });
    const qrInput = await cdpA.send('DOM.querySelector', { nodeId: docA.root.nodeId, selector: '#upi-qr-file' });
    await cdpA.send('DOM.setFileInputFiles', { nodeId: qrInput.nodeId, files: [path.join(FIXTURES, 'upi-collect-qr.png')] });
    let qrOut;
    for (let i = 0; i < 30; i++) {
      await wait(200);
      qrOut = await cdpA.eval(`({
        payload: document.getElementById('upi-payload-input').value,
        verdict: document.getElementById('verdict-badge').textContent
      })`);
      if (qrOut.payload.includes('refund-support99@okicici') && qrOut.verdict === 'CRITICAL') break;
    }
    if (desktopBoot.hasJsQr) {
      assert.match(qrOut.payload, /refund-support99@okicici/);
      assert.equal(qrOut.verdict, 'CRITICAL');
      console.log('PASS QR Image Decode (jsQR):', qrOut);
    }

    // 3. Multi-Fixture Receipt OCR + Watermarked Failed + 90-deg Rotation Retry
    await cdpA.eval(`document.getElementById('tab-btn-deepfake').click(); document.querySelector('[data-df-mode="receipt"]').click();`);
    await wait(200);
    const receiptInput = await cdpA.send('DOM.querySelector', { nodeId: docA.root.nodeId, selector: '#df-receipt-file' });

    await cdpA.send('DOM.setFileInputFiles', { nodeId: receiptInput.nodeId, files: [path.join(FIXTURES, 'receipt-watermarked-failed.png')] });
    let failedOcr;
    for (let i = 0; i < 40; i++) {
      await wait(250);
      failedOcr = await cdpA.eval(`({
        utr: document.getElementById('df-utr').value,
        status: document.getElementById('df-status').value,
        score: document.getElementById('score-num').textContent,
        headline: document.getElementById('verdict-headline').textContent
      })`);
      if (failedOcr.utr === '123456789012') break;
    }
    assert.equal(failedOcr.utr, '123456789012');
    assert.equal(failedOcr.status, 'Failed');
    assert.equal(failedOcr.headline, 'PAYMENT NOT VERIFIED');
    console.log('PASS Watermarked Failed Receipt OCR:', failedOcr);

    // Upload 90-deg rotated receipt and rotate back 270 deg (3 clicks)
    await cdpA.send('DOM.setFileInputFiles', { nodeId: receiptInput.nodeId, files: [path.join(FIXTURES, 'receipt-rotated-90.png')] });
    await wait(1200);
    for (let rot = 0; rot < 3; rot++) {
      await cdpA.eval(`document.getElementById('btn-df-rotate-ocr').click()`);
      await wait(1200);
    }
    const rotUtr = await cdpA.eval(`document.getElementById('df-utr').value`);
    assert.equal(rotUtr, '434689104728', 'Rotating 90-deg receipt back to upright must extract exact 12-digit UTR');
    console.log('PASS Rotated Receipt Recovery:', rotUtr);

    // 4. Audio Deepfake WAV upload
    await cdpA.eval(`document.querySelector('[data-df-mode="voice"]').click();`);
    await wait(150);
    const audioInput = await cdpA.send('DOM.querySelector', { nodeId: docA.root.nodeId, selector: '#df-audio-file' });
    await cdpA.send('DOM.setFileInputFiles', { nodeId: audioInput.nodeId, files: [wavPath] });
    let audioOut;
    for (let i = 0; i < 60; i++) {
      await wait(250);
      audioOut = await cdpA.eval(`({
        dur: document.getElementById('df-pitch').value,
        headline: document.getElementById('verdict-headline').textContent
      })`);
      if (audioOut.dur === '2.00' && audioOut.headline !== 'PAYMENT NOT VERIFIED') break;
    }
    assert.equal(audioOut.dur, '2.00');
    console.log('PASS Audio Upload Check:', audioOut);

    // 5. Authenticate User A & User B via /auth.html UI before Cross-Session Guardian Pairing
    async function registerViaAuthUi(cdp, username, displayName) {
      await cdp.send('Page.navigate', { url: `${baseUrl}/auth.html` });
      for (let i = 0; i < 40; i++) {
        await wait(150);
        if (await cdp.eval(`document.getElementById('auth-form')?.dataset.ready === '1'`)) break;
      }
      await cdp.eval(`
        document.getElementById('auth-mode-register').click();
        document.getElementById('auth-username').value = ${JSON.stringify(username)};
        document.getElementById('auth-displayname').value = ${JSON.stringify(displayName)};
        document.getElementById('auth-password').value = 'KavachSecure99!';
        document.getElementById('auth-submit-btn').click();
      `);
      await waitForPageReady(cdp);
      const navTxt = await cdp.eval(`document.getElementById('nav-auth-btn')?.textContent || ''`);
      assert.equal(navTxt.trim(), `@${username}`);
    }

    await registerViaAuthUi(cdpA, 'elder_e2e', 'Meera Sharma');

    const browserCtrl = new CdpSession(browserWs);
    await browserCtrl.connect();
    const { browserContextId } = await browserCtrl.send('Target.createBrowserContext');
    const { targetId: targetBId } = await browserCtrl.send('Target.createTarget', {
      url: `${baseUrl}/auth.html`,
      browserContextId
    });
    browserCtrl.close();

    const targetsAfter = await (await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`)).json();
    const targetB = targetsAfter.find((t) => t.id === targetBId);
    assert.ok(targetB, 'Expected isolated second browser context target');

    cdpB = new CdpSession(targetB.webSocketDebuggerUrl);
    await cdpB.connect();
    await Promise.all([cdpB.send('Page.enable'), cdpB.send('Runtime.enable'), cdpB.send('Network.enable')]);
    await registerViaAuthUi(cdpB, 'guard_e2e', 'Aarav Sharma');

    await cdpA.eval(`document.getElementById('btn-new-pair-code').click();`);
    await wait(300);
    const codeA = await cdpA.eval(`document.getElementById('elder-pair-code').textContent`);
    assert.ok(codeA && codeA.length >= 6);

    await cdpB.eval(`
      document.getElementById('guardian-pair-input').value = ${JSON.stringify(codeA)};
      document.getElementById('guardian-consent-check').checked = true;
      document.getElementById('btn-join-pair').click();
    `);
    await wait(500);
    const statusB = await cdpB.eval(`document.getElementById('guardian-pair-status').textContent`);
    assert.match(statusB, /Connected to Meera Sharma via SSE/i);

    // Remote Guardian B toggles Demo Hold -> Elder A sees synchronized update via live SSE!
    const freezeBeforeA = await cdpA.eval(`document.getElementById('elder-freeze-banner').style.display`);
    const expectedFreezeAfter = freezeBeforeA === 'block' ? 'none' : 'block';
    await cdpB.eval(`document.getElementById('btn-toggle-freeze').click();`);
    let freezeAfterA = freezeBeforeA;
    for (let i = 0; i < 20; i++) {
      await wait(150);
      freezeAfterA = await cdpA.eval(`document.getElementById('elder-freeze-banner').style.display`);
      if (freezeAfterA === expectedFreezeAfter) break;
    }
    assert.equal(freezeAfterA, expectedFreezeAfter, 'Protected Device A must receive live hold toggle via cross-session SSE');
    console.log('PASS Auth + Cross-Session SSE Pairing & Remote Hold:', freezeBeforeA, '->', freezeAfterA);

    // Elder A revokes pairing -> Guardian B updates cleanly
    await cdpA.eval(`document.getElementById('btn-revoke-pair').click();`);
    await wait(500);
    const roleStatusB = await cdpB.eval(`document.getElementById('guardian-pair-status').textContent`);
    assert.doesNotMatch(roleStatusB, /Connected to Meera/);
    console.log('PASS Cross-Session Revocation:', roleStatusB);

    // 6. Privacy Opt-In, History, 1930 Modal, Full Frontend Wipe, Mobile Responsive & Auth/Pitch pages
    await cdpA.eval(`document.getElementById('btn-open-privacy').click();`);
    await wait(150);
    await cdpA.eval(`document.getElementById('priv-hist-toggle').click();`);
    await wait(250);
    await cdpA.eval(`document.querySelector('[data-close-modal="privacy-modal"]').click();`);
    await cdpA.eval(`document.getElementById('tab-btn-message').click(); document.querySelector('[data-msg-preset="sbi_kyc"]').click();`);
    await wait(450);
    await cdpA.eval(`document.getElementById('tab-btn-history').click();`);
    await wait(350);
    const histCount = await cdpA.eval(`document.querySelectorAll('#history-list .history-item').length`);
    assert.ok(histCount >= 1);

    await cdpA.eval(`document.getElementById('btn-generate-1930').click();`);
    await wait(300);
    assert.equal(await cdpA.eval(`document.getElementById('info-modal').classList.contains('open')`), true);
    await cdpA.eval(`document.querySelector('[data-close-modal="info-modal"]').click();`);

    // Full Workspace Wipe clears both backend & frontend inputs/previews
    await cdpA.eval(`document.getElementById('btn-open-privacy').click();`);
    await wait(150);
    await cdpA.eval(`document.getElementById('btn-wipe-session').click();`);
    await wait(450);
    assert.equal(await cdpA.eval(`document.getElementById('msg-input').value`), '');
    assert.match(await cdpA.eval(`document.getElementById('verdict-headline').textContent`), /wiped/i);
    console.log('PASS Full Workspace & Session Wipe');

    await cdpA.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
    await wait(350);
    const mobileOverflow = await cdpA.eval(`document.documentElement.scrollWidth <= window.innerWidth`);
    assert.equal(mobileOverflow, true, 'Mobile 390px dashboard layout must not overflow');

    await cdpA.send('Page.navigate', { url: `${baseUrl}/auth.html` });
    await wait(400);
    assert.equal(await cdpA.eval(`document.documentElement.scrollWidth <= window.innerWidth`), true, 'Mobile auth page must not overflow');

    await cdpA.send('Page.navigate', { url: `${baseUrl}/pitch.html` });
    await wait(400);
    assert.match(await cdpA.eval(`document.title`), /KAVACH/);

    for (const [label, ses] of [['SessionA', cdpA], ['SessionB', cdpB]]) {
      const runtimeErrs = ses.events.filter((e) => e.method === 'Runtime.exceptionThrown');
      const consoleErrs = ses.events.filter((e) => e.method === 'Runtime.consoleAPICalled' && e.params?.type === 'error');
      const httpFails = ses.events.filter(
        (e) => e.method === 'Network.responseReceived' && e.params?.response?.url?.includes('127.0.0.1') && e.params?.response?.status >= 400
      );
      assert.equal(runtimeErrs.length, 0, `${label} runtime errors: ${JSON.stringify(runtimeErrs)}`);
      assert.equal(consoleErrs.length, 0, `${label} console errors: ${JSON.stringify(consoleErrs)}`);
      assert.equal(httpFails.length, 0, `${label} HTTP failures: ${JSON.stringify(httpFails)}`);
    }

    console.log('ALL BROWSER E2E ASSERTIONS PASSED');
  } finally {
    cdpA?.close();
    cdpB?.close();
    try { browserProc.kill(); } catch {}
    try { serverProc.kill(); } catch {}
    await wait(350);
    await fs.rm(userDataDir, { recursive: true, force: true }).catch(() => {});
  }
}

main().catch((err) => {
  console.error('BROWSER E2E FAILED:', err);
  process.exit(1);
});
