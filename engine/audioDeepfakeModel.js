/**
 * Pretrained CPU Audio Deepfake Classifier Integration
 * Uses @huggingface/transformers + MIT-licensed `ai8shiro/deepfake-audio-wav2vec2-ONNX` (q4 quantized).
 * Enforces a pinned cryptographic integrity manifest covering ALL model artifacts loaded in production
 * (config, preprocessor_config, ONNX weights, etc.) and keeps inference disabled unless 100% verified.
 * NEVER generates or fabricates probabilities.
 */

import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createHash, timingSafeEqual } from 'node:crypto';
import { Worker } from 'node:worker_threads';

const MODEL_ID = 'ai8shiro/deepfake-audio-wav2vec2-ONNX';
const MODEL_LICENSE = 'MIT';
const MODEL_DTYPE = 'q4';
const HF_CACHE_DIR_NAME = `models--${MODEL_ID.replace(/\//g, '--')}`;
const REQUIRED_MODEL_ARTIFACTS = ['config.json', 'preprocessor_config.json'];

let verifiedInSession = false;
let lastUsedMode = null;

function isSha256Hex(v) {
  return typeof v === 'string' && /^[0-9a-f]{64}$/i.test(v.trim());
}

function timingSafeHexEqual(a, b) {
  if (!isSha256Hex(a) || !isSha256Hex(b)) return false;
  return timingSafeEqual(Buffer.from(a.trim().toLowerCase(), 'hex'), Buffer.from(b.trim().toLowerCase(), 'hex'));
}

async function resolveModelDirectories(transformersEnv = null) {
  const results = [];
  if (transformersEnv?.cacheDir) {
    const dir = path.join(transformersEnv.cacheDir, ...MODEL_ID.split('/'));
    if (fsSync.existsSync(dir)) {
      results.push({ modelDir: dir, cacheRoot: transformersEnv.cacheDir });
    }
  }
  const hubRoots = [
    process.env.HF_HOME ? path.join(process.env.HF_HOME, 'hub') : null,
    path.join(os.homedir(), '.cache', 'huggingface', 'hub')
  ].filter(Boolean);

  for (const hubDir of hubRoots) {
    const snapshotsDir = path.join(hubDir, HF_CACHE_DIR_NAME, 'snapshots');
    const snaps = await fs.readdir(snapshotsDir).catch(() => []);
    for (const snap of snaps) {
      const candidate = path.join(snapshotsDir, snap);
      if (fsSync.existsSync(candidate)) {
        results.push({ modelDir: candidate, cacheRoot: candidate });
      }
    }
  }
  return results;
}

async function collectModelFiles(rootDir) {
  const out = new Map();
  async function walk(current, prefix = '') {
    const entries = await fs.readdir(current, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      const st = await fs.lstat(full);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing symbolic link inside model directory: ${rel}`);
      }
      if (st.isDirectory()) {
        await walk(full, rel);
      } else if (st.isFile()) {
        const bytes = await fs.readFile(full);
        const sha256 = createHash('sha256').update(bytes).digest('hex');
        if (rel.endsWith('.onnx')) {
          if (bytes.length < 1024 || bytes.subarray(0, 4).equals(Buffer.alloc(4))) {
            throw new Error(`Invalid or truncated ONNX header in ${rel}`);
          }
        }
        out.set(rel, { rel, path: full, size: st.size, sha256 });
      } else {
        throw new Error(`Unsupported file type inside model directory: ${rel}`);
      }
    }
  }
  await walk(rootDir);
  return out;
}

export async function loadPinnedAudioManifest(rawSpec = process.env.KAVACH_AUDIO_MODEL_MANIFEST || '') {
  const spec = String(rawSpec || '').trim();
  if (!spec) return null;
  let parsed;
  if (spec.startsWith('{')) {
    parsed = JSON.parse(spec);
  } else {
    const rawJson = await fs.readFile(spec, 'utf8');
    parsed = JSON.parse(rawJson);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Audio integrity manifest must be a JSON object');
  }
  if (parsed.modelId !== MODEL_ID || parsed.dtype !== MODEL_DTYPE) {
    throw new Error(`Manifest modelId/dtype mismatch (expected ${MODEL_ID} / ${MODEL_DTYPE})`);
  }
  if (!parsed.files || typeof parsed.files !== 'object' || Array.isArray(parsed.files)) {
    throw new Error('Manifest must contain a files hash map');
  }
  const normalizedFiles = new Map();
  for (const [rawRel, digest] of Object.entries(parsed.files)) {
    const rel = String(rawRel).replace(/\\/g, '/').replace(/^\/+/, '');
    if (!rel || rel.includes('..') || !isSha256Hex(digest)) {
      throw new Error(`Invalid manifest entry for artifact: ${rawRel}`);
    }
    normalizedFiles.set(rel, String(digest).trim().toLowerCase());
  }
  if (normalizedFiles.size === 0) {
    throw new Error('Manifest files map cannot be empty');
  }
  return { modelId: parsed.modelId, dtype: parsed.dtype, files: normalizedFiles };
}

export async function buildAudioModelManifest(transformersEnv = null) {
  const dirs = await resolveModelDirectories(transformersEnv);
  if (dirs.length === 0) {
    throw new Error('No cached model directory found to generate manifest');
  }
  const filesMap = await collectModelFiles(dirs[0].modelDir);
  const files = {};
  for (const [rel, info] of [...filesMap.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    files[rel] = info.sha256;
  }
  return { modelId: MODEL_ID, dtype: MODEL_DTYPE, files };
}

export async function verifyAudioModelIntegrity(transformersEnv = null, options = {}) {
  const isProduction = options.isProduction ?? process.env.NODE_ENV === 'production';
  const manifestSpec = options.manifestSpec ?? process.env.KAVACH_AUDIO_MODEL_MANIFEST ?? '';
  const dirs = await resolveModelDirectories(transformersEnv);

  if (dirs.length === 0) {
    return {
      cached: false,
      ok: false,
      manifestVerified: false,
      files: [],
      modelDir: null,
      cacheRoot: null,
      reason: 'No cached audio model directory found locally'
    };
  }

  let manifest = null;
  if (String(manifestSpec || '').trim()) {
    try {
      manifest = await loadPinnedAudioManifest(manifestSpec);
    } catch (err) {
      return {
        cached: true,
        ok: false,
        manifestVerified: false,
        files: [],
        modelDir: dirs[0].modelDir,
        cacheRoot: dirs[0].cacheRoot,
        reason: `Invalid KAVACH_AUDIO_MODEL_MANIFEST: ${err.message}`
      };
    }
  } else if (isProduction) {
    return {
      cached: true,
      ok: false,
      manifestVerified: false,
      files: [],
      modelDir: dirs[0].modelDir,
      cacheRoot: dirs[0].cacheRoot,
      reason: 'Production audio inference requires pinned KAVACH_AUDIO_MODEL_MANIFEST covering all artifacts'
    };
  }

  let diskFiles;
  try {
    diskFiles = await collectModelFiles(dirs[0].modelDir);
  } catch (err) {
    return {
      cached: true,
      ok: false,
      manifestVerified: false,
      files: [],
      modelDir: dirs[0].modelDir,
      cacheRoot: dirs[0].cacheRoot,
      reason: err.message
    };
  }

  if (diskFiles.size === 0) {
    return {
      cached: false,
      ok: false,
      manifestVerified: false,
      files: [],
      modelDir: dirs[0].modelDir,
      cacheRoot: dirs[0].cacheRoot,
      reason: 'Model directory contains zero files'
    };
  }

  const onnxEntries = [...diskFiles.values()].filter((f) => f.rel.endsWith('.onnx'));
  if (onnxEntries.length === 0) {
    return {
      cached: true,
      ok: false,
      manifestVerified: false,
      files: [...diskFiles.values()],
      modelDir: dirs[0].modelDir,
      cacheRoot: dirs[0].cacheRoot,
      reason: 'No ONNX weight files present in model directory'
    };
  }

  // Enforce complete required config + preprocessor + weights artifact coverage when verifying against manifest or production
  if (manifest) {
    for (const reqArt of REQUIRED_MODEL_ARTIFACTS) {
      if (!manifest.files.has(reqArt) || !diskFiles.has(reqArt)) {
        return {
          cached: true,
          ok: false,
          manifestVerified: false,
          files: [...diskFiles.values()],
          modelDir: dirs[0].modelDir,
          cacheRoot: dirs[0].cacheRoot,
          reason: `Required audio artifact missing from manifest or disk: ${reqArt}`
        };
      }
    }
    if (![...manifest.files.keys()].some((k) => k.endsWith('.onnx'))) {
      return {
        cached: true,
        ok: false,
        manifestVerified: false,
        files: [...diskFiles.values()],
        modelDir: dirs[0].modelDir,
        cacheRoot: dirs[0].cacheRoot,
        reason: 'Manifest does not declare any ONNX model weights'
      };
    }
    // Reject extra unverified artifacts sitting in the directory
    for (const rel of diskFiles.keys()) {
      if (!manifest.files.has(rel)) {
        return {
          cached: true,
          ok: false,
          manifestVerified: false,
          files: [...diskFiles.values()],
          modelDir: dirs[0].modelDir,
          cacheRoot: dirs[0].cacheRoot,
          reason: `Unmanifested file present in audio model directory: ${rel}`
        };
      }
    }
    // Reject missing manifest declarations or hash mismatches
    for (const [rel, expectedHash] of manifest.files.entries()) {
      const actual = diskFiles.get(rel);
      if (!actual) {
        return {
          cached: true,
          ok: false,
          manifestVerified: false,
          files: [...diskFiles.values()],
          modelDir: dirs[0].modelDir,
          cacheRoot: dirs[0].cacheRoot,
          reason: `Manifest artifact missing on disk: ${rel}`
        };
      }
      if (!timingSafeHexEqual(actual.sha256, expectedHash)) {
        return {
          cached: true,
          ok: false,
          manifestVerified: false,
          files: [...diskFiles.values()],
          modelDir: dirs[0].modelDir,
          cacheRoot: dirs[0].cacheRoot,
          reason: `SHA-256 mismatch for audio model artifact: ${rel}`
        };
      }
    }
  }

  // Optional single-ONNX pin compatibility check if KAVACH_AUDIO_MODEL_SHA256 is also supplied
  const legacyOnnxPin = (process.env.KAVACH_AUDIO_MODEL_SHA256 || '').trim().toLowerCase();
  if (legacyOnnxPin && !onnxEntries.some((f) => timingSafeHexEqual(f.sha256, legacyOnnxPin))) {
    return {
      cached: true,
      ok: false,
      manifestVerified: false,
      files: [...diskFiles.values()],
      modelDir: dirs[0].modelDir,
      cacheRoot: dirs[0].cacheRoot,
      reason: 'Cached ONNX weights failed KAVACH_AUDIO_MODEL_SHA256 verification'
    };
  }

  return {
    cached: true,
    ok: true,
    manifestVerified: Boolean(manifest),
    modelDir: dirs[0].modelDir,
    cacheRoot: dirs[0].cacheRoot,
    files: [...diskFiles.values()],
    reason: manifest ? 'Pinned audio artifact manifest verified cleanly' : 'Local ONNX model files present'
  };
}

export function measurePcmMetrics(pcm16k, sampleRate = 16000) {
  if (!Array.isArray(pcm16k) || pcm16k.length === 0) {
    return { valid: false, reason: 'No PCM waveform samples supplied.' };
  }
  let energy = 0;
  let clipped = 0;
  for (let i = 0; i < pcm16k.length; i++) {
    const v = pcm16k[i];
    if (typeof v !== 'number' || !Number.isFinite(v) || v < -1.5 || v > 1.5) {
      return { valid: false, reason: 'Waveform array contains invalid or out-of-range sample values.' };
    }
    energy += v * v;
    if (Math.abs(v) >= 0.98) clipped++;
  }
  const durationSeconds = pcm16k.length / sampleRate;
  const rms = Math.sqrt(energy / pcm16k.length);
  const rmsDb = Math.max(-120, 20 * Math.log10(rms || 1e-6));
  const clippingRatio = clipped / pcm16k.length;
  return { valid: true, durationSeconds, rmsDb, clippingRatio, sampleRate };
}

export async function getAudioModelStatus() {
  let transformersAvailable = false;
  let transformersEnv = null;
  try {
    const mod = await import('@huggingface/transformers');
    transformersAvailable = true;
    transformersEnv = mod.env || null;
  } catch {
    transformersAvailable = false;
  }

  const enabled = process.env.KAVACH_ENABLE_LOCAL_MODEL !== 'false';
  const integrity = transformersAvailable ? await verifyAudioModelIntegrity(transformersEnv) : { cached: false, ok: false, manifestVerified: false };
  const weightsCached = Boolean(integrity.cached);
  const loadedInMemory = Boolean(verifiedInSession);
  const isProd = process.env.NODE_ENV === 'production';
  const ready = Boolean(enabled && transformersAvailable && integrity.ok && (!isProd || integrity.manifestVerified));

  let note = 'Optional @huggingface/transformers not installed; audio authenticity remains INCONCLUSIVE.';
  if (!enabled) {
    note = 'Local CPU voice model disabled by KAVACH_ENABLE_LOCAL_MODEL=false.';
  } else if (transformersAvailable && !integrity.ok && (isProd || weightsCached)) {
    note = integrity.reason || 'Audio model manifest verification incomplete; inference disabled.';
  } else if (verifiedInSession) {
    note = `${MODEL_ID} (${MODEL_DTYPE}, ${lastUsedMode || 'isolated-worker'}) verified via CPU inference in this session.`;
  } else if (transformersAvailable && ready) {
    note = `${MODEL_ID} (${MODEL_DTYPE}) verified on disk (runs in isolated worker on demand).`;
  } else if (transformersAvailable) {
    note = 'Runtime installed, but verified model artifacts/manifest are not configured locally yet.';
  }

  return {
    transformersAvailable,
    enabled,
    weightsCached,
    manifestVerified: Boolean(integrity.manifestVerified),
    loadedInMemory,
    verifiedInSession,
    modelId: MODEL_ID,
    license: MODEL_LICENSE,
    dtype: MODEL_DTYPE,
    ready,
    note
  };
}

export function validateAudioQuality({ durationSeconds, rmsDb, clippingRatio = 0, sampleRate = 16000 }) {
  const issues = [];
  if (!Number.isFinite(durationSeconds) || durationSeconds < 1.5) {
    issues.push('Clip is too short (< 1.5s) for reliable speech classification.');
  } else if (durationSeconds > 180) {
    issues.push('Clip exceeds 180s analysis limit.');
  }
  if (!Number.isFinite(rmsDb) || rmsDb < -50) {
    issues.push('Signal level is near-silent (< -50 dBFS).');
  }
  if (Number.isFinite(clippingRatio) && clippingRatio > 0.08) {
    issues.push('Heavy waveform clipping (> 8%) distorts spectral features.');
  }
  if (!Number.isFinite(sampleRate) || sampleRate < 8000) {
    issues.push('Sample rate too low (< 8 kHz).');
  }
  return { ok: issues.length === 0, issues };
}

export function interpretClassificationOutputs(outputs) {
  if (!Array.isArray(outputs) || outputs.length < 2) {
    return { valid: false, reason: 'Classifier did not return all expected class scores.' };
  }

  const fakeItem = outputs.find((o) => /^(fake|spoof)$/i.test(String(o?.label || '').trim()));
  const realItem = outputs.find((o) => /^(real|bonafide|human)$/i.test(String(o?.label || '').trim()));
  if (!fakeItem || !realItem) {
    return { valid: false, reason: 'Expected "fake" and "real" output classes were missing or unrecognized.' };
  }

  const rawFake = Number(fakeItem.score);
  const rawReal = Number(realItem.score);
  if (!Number.isFinite(rawFake) || !Number.isFinite(rawReal) || rawFake < 0 || rawReal < 0) {
    return { valid: false, reason: 'Classifier emitted non-finite confidence scores.' };
  }

  const total = rawFake + rawReal;
  if (total <= 0.5) {
    return { valid: false, reason: 'Class probability mass was too low to interpret safely.' };
  }

  const fakeScore = rawFake / total;
  const realScore = rawReal / total;
  const margin = Math.abs(fakeScore - realScore);

  let verdict = 'INCONCLUSIVE — LOW CONFIDENCE MARGIN';
  if (margin >= 0.25) {
    verdict =
      fakeScore > realScore
        ? 'SYNTHETIC ARTIFACT SIGNAL (MODEL INDICATION)'
        : 'NO SYNTHETIC ARTIFACT DETECTED (NOT PROOF)';
  }

  return {
    valid: true,
    verdict,
    fakeProbability: Math.round(fakeScore * 1000) / 10,
    realProbability: Math.round(realScore * 1000) / 10,
    margin: Math.round(margin * 1000) / 1000
  };
}

async function runIsolatedWorkerInference({
  pcm16k,
  forceLocalOnly,
  cacheRoot = null,
  verifiedManifest = [],
  signal = null,
  timeoutMs = 15000
}) {
  if (signal?.aborted) {
    const err = new Error('Audio inference aborted by caller');
    err.aborted = true;
    throw err;
  }
  const inputArray = Float32Array.from(pcm16k.slice(0, 240000));
  const workerUrl = new URL('./audioInferenceWorker.js', import.meta.url);

  return await new Promise((resolve, reject) => {
    const worker = new Worker(workerUrl, {
      workerData: {
        pcmArray: inputArray,
        modelId: MODEL_ID,
        dtype: MODEL_DTYPE,
        forceLocalOnly,
        cacheRoot,
        verifiedManifest
      }
    });
    let settled = false;
    let terminating = false;

    const finish = (err, outputs) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      if (err) reject(err);
      else resolve(outputs);
    };

    const terminateAndFinish = (err) => {
      if (terminating || settled) return;
      terminating = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      worker
        .terminate()
        .catch(() => {})
        .finally(() => finish(err));
    };

    const onAbort = () => {
      const err = new Error('Audio inference aborted by caller');
      err.aborted = true;
      terminateAndFinish(err);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => {
      terminateAndFinish(new Error('Audio model inference timed out'));
    }, timeoutMs);

    worker.on('message', (msg) => {
      if (terminating || settled) return;
      worker
        .terminate()
        .catch(() => {})
        .finally(() => {
          if (msg && msg.ok) finish(null, msg.outputs);
          else finish(new Error(msg?.error || 'Isolated audio inference failed'));
        });
    });
    worker.on('error', (err) => terminateAndFinish(err));
    worker.on('exit', (code) => {
      if (!terminating && !settled) finish(new Error(`Audio inference worker exited unexpectedly (code ${code})`));
    });
  });
}

export async function classifyAudioDeepfake({
  pcm16k = null,
  durationSeconds = null,
  rmsDb = null,
  clippingRatio = 0,
  signal = null
} = {}) {
  const status = await getAudioModelStatus();

  if (Array.isArray(pcm16k) && pcm16k.length > 0) {
    const measured = measurePcmMetrics(pcm16k, 16000);
    if (!measured.valid) {
      return {
        evaluated: false,
        verdict: 'INCONCLUSIVE — INVALID WAVEFORM DATA',
        fakeProbability: null,
        realProbability: null,
        modelUsed: null,
        quality: { ok: false, issues: [measured.reason] },
        reason: measured.reason,
        limitations: ['Re-upload a standard PCM WAV or MP3 recording.']
      };
    }
    durationSeconds = measured.durationSeconds;
    rmsDb = measured.rmsDb;
    clippingRatio = measured.clippingRatio;
  }

  const quality = validateAudioQuality({ durationSeconds, rmsDb, clippingRatio, sampleRate: 16000 });

  if (!quality.ok) {
    return {
      evaluated: false,
      verdict: 'INCONCLUSIVE — AUDIO QUALITY INSUFFICIENT',
      fakeProbability: null,
      realProbability: null,
      modelUsed: null,
      quality,
      measuredMetrics: { durationSeconds, rmsDb, clippingRatio },
      reason: quality.issues.join(' '),
      limitations: ['Short, near-silent, or heavily clipped audio cannot be reliably evaluated.']
    };
  }

  if (!Array.isArray(pcm16k) || pcm16k.length < 16000 * 1.5) {
    return {
      evaluated: false,
      verdict: 'INCONCLUSIVE — NO WAVEFORM SUPPLIED',
      fakeProbability: null,
      realProbability: null,
      modelUsed: null,
      quality,
      reason: 'Decoded 16 kHz mono PCM waveform (>= 1.5s) is required for model inference.',
      limitations: ['Run inspection with an uploaded audio file in the browser.']
    };
  }

  if (!status.transformersAvailable || !status.enabled) {
    return {
      evaluated: false,
      verdict: 'INCONCLUSIVE — VOICE MODEL NOT INSTALLED',
      fakeProbability: null,
      realProbability: null,
      modelUsed: null,
      quality,
      measuredMetrics: { durationSeconds, rmsDb, clippingRatio },
      reason: status.note,
      limitations: [
        'Run `npm install --ignore-scripts` and `npm run setup:models` to cache and manifest-pin local CPU Wav2Vec2 artifacts.',
        'Simple RMS/duration metrics cannot distinguish cloned speech from real human speech.'
      ]
    };
  }

  try {
    const mod = await import('@huggingface/transformers');
    const isProduction = process.env.NODE_ENV === 'production';
    const allowRuntimeDownload = !isProduction && process.env.KAVACH_ALLOW_RUNTIME_MODEL_DOWNLOAD === 'true';

    const integrity = await verifyAudioModelIntegrity(mod.env || null, { isProduction });

    if (isProduction && !integrity.manifestVerified) {
      return {
        evaluated: false,
        verdict: 'INCONCLUSIVE — MANIFEST VERIFICATION INCOMPLETE',
        fakeProbability: null,
        realProbability: null,
        modelUsed: null,
        quality,
        reason: integrity.reason || 'Production inference disabled until pinned KAVACH_AUDIO_MODEL_MANIFEST verification passes.',
        limitations: ['Generate a pinned manifest covering every cached model artifact and configure KAVACH_AUDIO_MODEL_MANIFEST.']
      };
    }

    if (!integrity.cached && !allowRuntimeDownload) {
      return {
        evaluated: false,
        verdict: 'INCONCLUSIVE — MODEL WEIGHTS NOT PINNED LOCALLY',
        fakeProbability: null,
        realProbability: null,
        modelUsed: null,
        quality,
        reason: 'Pretrained audio artifacts are not cached locally and uncontrolled runtime downloads are disabled.',
        limitations: ['Run `npm run setup:models` during provisioning and pin KAVACH_AUDIO_MODEL_MANIFEST.']
      };
    }

    if (integrity.cached && !integrity.ok) {
      return {
        evaluated: false,
        verdict: 'INCONCLUSIVE — MODEL INTEGRITY CHECK FAILED',
        fakeProbability: null,
        realProbability: null,
        modelUsed: null,
        quality,
        reason: integrity.reason,
        limitations: ['Remove modified/incomplete local model artifacts and re-run `npm run setup:models`.']
      };
    }

    const forceLocalOnly = !allowRuntimeDownload || integrity.cached;
    const verifiedManifest = integrity.files.map((f) => ({ path: f.path, sha256: f.sha256 }));

    const outputs = await runIsolatedWorkerInference({
      pcm16k,
      forceLocalOnly,
      cacheRoot: integrity.cacheRoot,
      verifiedManifest,
      signal,
      timeoutMs: 15000
    });
    const parsed = interpretClassificationOutputs(outputs);

    if (!parsed.valid) {
      return {
        evaluated: false,
        verdict: 'INCONCLUSIVE — CLASSIFIER OUTPUT INVALID',
        fakeProbability: null,
        realProbability: null,
        modelUsed: `${MODEL_ID} (${MODEL_LICENSE}, Wav2Vec2 ${MODEL_DTYPE}, Isolated Worker CPU)`,
        quality,
        reason: parsed.reason,
        limitations: ['Model returned unexpected or incomplete class probabilities.']
      };
    }

    verifiedInSession = true;
    lastUsedMode = 'isolated-worker';
    return {
      evaluated: true,
      verdict: parsed.verdict,
      fakeProbability: parsed.fakeProbability,
      realProbability: parsed.realProbability,
      modelUsed: `${MODEL_ID} (${MODEL_LICENSE}, Wav2Vec2 ${MODEL_DTYPE}, Isolated Worker CPU)`,
      quality,
      measuredMetrics: {
        durationSeconds: Number(durationSeconds.toFixed(2)),
        rmsDb: Number(rmsDb.toFixed(1)),
        clippingRatio: Number(clippingRatio.toFixed(4))
      },
      reason:
        parsed.margin < 0.25
          ? `Model probability margin (${Math.round(parsed.margin * 100)}%) is below threshold; treat as inconclusive.`
          : 'Evaluated locally in isolated CPU worker from verified artifacts and 16 kHz waveform.',
      limitations: [
        'Model trained primarily on English ASVspoof 2021 PA; telephony codecs, background noise, or non-English accents affect accuracy.',
        'Model output is a screening signal, never cryptographic proof of speaker identity.'
      ]
    };
  } catch (err) {
    if (err?.aborted) {
      return {
        evaluated: false,
        verdict: 'INCONCLUSIVE — INFERENCE ABORTED',
        fakeProbability: null,
        realProbability: null,
        modelUsed: null,
        quality,
        reason: 'Audio inference worker terminated cleanly after cancellation.',
        limitations: ['Re-run audio inspection to complete deepfake model screening.']
      };
    }
    return {
      evaluated: false,
      verdict: 'INCONCLUSIVE — MODEL UNAVAILABLE',
      fakeProbability: null,
      realProbability: null,
      modelUsed: null,
      quality,
      reason: `Local ONNX model could not load (${err?.message || 'weights missing offline'}).`,
      limitations: ['Run `npm run setup:models` cleanly and verify KAVACH_AUDIO_MODEL_MANIFEST.']
    };
  }
}
