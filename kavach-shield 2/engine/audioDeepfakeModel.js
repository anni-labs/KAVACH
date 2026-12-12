/**
 * Pretrained CPU Audio Deepfake Classifier Integration
 * Uses @huggingface/transformers + MIT-licensed `ai8shiro/deepfake-audio-wav2vec2-ONNX` (q4 quantized Wav2Vec2).
 * Accurately reports disk-cache & in-memory readiness, validates class labels, enforces audio quality gates,
 * and returns honest INCONCLUSIVE results when quality fails, classes are missing, margin is low, or weights are absent.
 * NEVER generates or fabricates probabilities.
 */

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const MODEL_ID = 'ai8shiro/deepfake-audio-wav2vec2-ONNX';
const MODEL_LICENSE = 'MIT';
const MODEL_DTYPE = 'q4';
const HF_CACHE_DIR_NAME = `models--${MODEL_ID.replace(/\//g, '--')}`;

let pipelinePromise = null;
let loadedPipeline = null;
let verifiedInSession = false;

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

async function hasCachedWeightsOnDisk(transformersEnv = null) {
  const candidates = [];
  if (transformersEnv?.cacheDir) {
    candidates.push(path.join(transformersEnv.cacheDir, MODEL_ID, 'onnx'));
  }
  const hubRoots = [
    process.env.HF_HOME ? path.join(process.env.HF_HOME, 'hub') : null,
    path.join(os.homedir(), '.cache', 'huggingface', 'hub')
  ].filter(Boolean);

  for (const onnxDir of candidates) {
    const files = await fs.readdir(onnxDir).catch(() => []);
    if (files.some((f) => f.endsWith('.onnx'))) return true;
  }

  for (const hubDir of hubRoots) {
    const snapshotsDir = path.join(hubDir, HF_CACHE_DIR_NAME, 'snapshots');
    try {
      const snapshots = await fs.readdir(snapshotsDir);
      for (const snap of snapshots) {
        const onnxDir = path.join(snapshotsDir, snap, 'onnx');
        const files = await fs.readdir(onnxDir).catch(() => []);
        if (files.some((f) => f.endsWith('.onnx'))) return true;
      }
    } catch {
      // ignore missing cache dir
    }
  }
  return false;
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
  const weightsCached = transformersAvailable ? await hasCachedWeightsOnDisk(transformersEnv) : false;
  const loadedInMemory = Boolean(loadedPipeline);
  const ready = Boolean(enabled && transformersAvailable && (loadedInMemory || weightsCached));

  let note = 'Optional @huggingface/transformers not installed; audio authenticity remains INCONCLUSIVE.';
  if (!enabled) {
    note = 'Local CPU voice model disabled by KAVACH_ENABLE_LOCAL_MODEL=false.';
  } else if (verifiedInSession && loadedInMemory) {
    note = `${MODEL_ID} (${MODEL_DTYPE}) loaded & verified via CPU inference in this session.`;
  } else if (loadedInMemory) {
    note = `${MODEL_ID} (${MODEL_DTYPE}) loaded in memory on CPU (awaiting verification).`;
  } else if (transformersAvailable && weightsCached) {
    note = `${MODEL_ID} (${MODEL_DTYPE}) cached on disk (not yet loaded in memory).`;
  } else if (transformersAvailable) {
    note = 'Runtime installed, but model weights are not cached locally yet. Run `npm run setup:models`.';
  }

  return {
    transformersAvailable,
    enabled,
    weightsCached,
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

async function getAudioClassifier({ preferLocal = true } = {}) {
  if (loadedPipeline) return loadedPipeline;
  if (!pipelinePromise) {
    pipelinePromise = (async () => {
      const { pipeline, env } = await import('@huggingface/transformers');
      const weightsCached = await hasCachedWeightsOnDisk(env);
      const forceLocalOnly =
        process.env.KAVACH_LOCAL_FILES_ONLY === 'true' ||
        (preferLocal && weightsCached && process.env.KAVACH_LOCAL_FILES_ONLY !== 'false');

      const clf = await pipeline('audio-classification', MODEL_ID, {
        dtype: MODEL_DTYPE,
        local_files_only: forceLocalOnly
      });
      loadedPipeline = clf;
      return clf;
    })().catch((err) => {
      pipelinePromise = null;
      loadedPipeline = null;
      throw err;
    });
  }
  return pipelinePromise;
}

export async function classifyAudioDeepfake({ pcm16k = null, durationSeconds = null, rmsDb = null, clippingRatio = 0 } = {}) {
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
    // Always enforce actual waveform sample measurements over client-supplied headers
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
        'Run `npm install --ignore-scripts` and `npm run setup:models` to enable local CPU Wav2Vec2 ONNX inference.',
        'Simple RMS/duration metrics cannot distinguish cloned speech from real human speech.'
      ]
    };
  }

  let timer;
  try {
    const classifier = await getAudioClassifier({ preferLocal: true });
    // Cap inference window to 15 seconds (240,000 samples at 16 kHz) with bounded 15s timeout
    const inputArray = Float32Array.from(pcm16k.slice(0, 240000));
    const outputs = await Promise.race([
      classifier(inputArray, { top_k: 5 }),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('Audio model inference timed out')), 15000);
      })
    ]);
    clearTimeout(timer);
    const parsed = interpretClassificationOutputs(outputs);

    if (!parsed.valid) {
      return {
        evaluated: false,
        verdict: 'INCONCLUSIVE — CLASSIFIER OUTPUT INVALID',
        fakeProbability: null,
        realProbability: null,
        modelUsed: `${MODEL_ID} (${MODEL_LICENSE}, Wav2Vec2 ${MODEL_DTYPE}, CPU)`,
        quality,
        reason: parsed.reason,
        limitations: ['Model returned unexpected or incomplete class probabilities.']
      };
    }

    verifiedInSession = true;
    return {
      evaluated: true,
      verdict: parsed.verdict,
      fakeProbability: parsed.fakeProbability,
      realProbability: parsed.realProbability,
      modelUsed: `${MODEL_ID} (${MODEL_LICENSE}, Wav2Vec2 ${MODEL_DTYPE}, CPU)`,
      quality,
      measuredMetrics: {
        durationSeconds: Number(durationSeconds.toFixed(2)),
        rmsDb: Number(rmsDb.toFixed(1)),
        clippingRatio: Number(clippingRatio.toFixed(4))
      },
      reason:
        parsed.margin < 0.25
          ? `Model probability margin (${Math.round(parsed.margin * 100)}%) is below threshold; treat as inconclusive.`
          : 'Evaluated locally on CPU from decoded 16 kHz waveform.',
      limitations: [
        'Model trained primarily on English ASVspoof 2021 PA; telephony codecs, background noise, or non-English accents affect accuracy.',
        'Model output is a screening signal, never cryptographic proof of speaker identity.'
      ]
    };
  } catch (err) {
    return {
      evaluated: false,
      verdict: 'INCONCLUSIVE — MODEL UNAVAILABLE',
      fakeProbability: null,
      realProbability: null,
      modelUsed: null,
      quality,
      reason: `Local ONNX model could not load (${err?.message || 'weights missing offline'}).`,
      limitations: ['Ensure internet access once and run `npm run setup:models` to cache weights locally.']
    };
  }
}
