/**
 * Isolated Worker Thread for CPU Wav2Vec2 ONNX audio deepfake classification.
 * Runs in an independent thread so timeout/request abort can terminate execution cleanly.
 * Re-verifies exact pinned artifact SHA-256 digests immediately before pipeline initialization.
 */
import fs from 'node:fs/promises';
import { createHash, timingSafeEqual } from 'node:crypto';
import { parentPort, workerData } from 'node:worker_threads';

async function verifyWorkerArtifacts(verifiedManifest = []) {
  for (const item of verifiedManifest) {
    const filePath = item?.path;
    const expected = String(item?.sha256 || '').trim().toLowerCase();
    if (!filePath || !/^[0-9a-f]{64}$/.test(expected)) {
      throw new Error('Incomplete worker artifact manifest entry');
    }
    const bytes = await fs.readFile(filePath);
    const actual = createHash('sha256').update(bytes).digest('hex');
    if (!timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(expected, 'hex'))) {
      throw new Error(`Worker artifact SHA-256 mismatch: ${filePath}`);
    }
  }
}

async function run() {
  const { pcmArray, modelId, dtype, forceLocalOnly, cacheRoot = null, verifiedManifest = [] } = workerData;
  const { pipeline, env } = await import('@huggingface/transformers');
  if (forceLocalOnly) {
    env.allowRemoteModels = false;
    env.allowLocalModels = true;
    if (cacheRoot) env.cacheDir = cacheRoot;
    await verifyWorkerArtifacts(verifiedManifest);
  }
  const classifier = await pipeline('audio-classification', modelId, {
    dtype,
    local_files_only: Boolean(forceLocalOnly)
  });
  const input = pcmArray instanceof Float32Array ? pcmArray : Float32Array.from(pcmArray);
  const outputs = await classifier(input, { top_k: 5 });
  parentPort.postMessage({ ok: true, outputs });
}

run().catch((err) => {
  parentPort.postMessage({ ok: false, error: err?.message || 'Audio worker inference failed' });
});
