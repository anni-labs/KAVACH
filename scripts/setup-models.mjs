/**
 * Optional local model setup script (`npm run setup:models`).
 * Downloads and verifies MIT-licensed `ai8shiro/deepfake-audio-wav2vec2-ONNX` (q4 quantized)
 * for CPU audio deepfake inference via `@huggingface/transformers`.
 * Exits with non-zero status if model download or inference fails.
 */

import '../config/loadEnv.js';
import { classifyAudioDeepfake, getAudioModelStatus } from '../engine/audioDeepfakeModel.js';

async function main() {
  console.log('Checking optional @huggingface/transformers runtime...');
  try {
    await import('@huggingface/transformers');
  } catch {
    console.error('FAILED: Optional dependency "@huggingface/transformers" is not installed.');
    console.error('Run `npm install --ignore-scripts` first, then re-run `npm run setup:models`.');
    process.exitCode = 1;
    return;
  }

  console.log('Downloading / verifying MIT-licensed ai8shiro/deepfake-audio-wav2vec2-ONNX (q4 quantized) on CPU...');
  const sampleCount = 32000; // 2.0s @ 16kHz
  const pcm16k = Array.from(
    { length: sampleCount },
    (_, i) => (Math.sin((2 * Math.PI * 165 * i) / 16000) + 0.35 * Math.sin((2 * Math.PI * 495 * i) / 16000)) * 0.2
  );

  const res = await classifyAudioDeepfake({
    pcm16k,
    durationSeconds: 2.0,
    rmsDb: -16.0,
    clippingRatio: 0
  });

  if (!res.evaluated || !Number.isFinite(res.fakeProbability) || !Number.isFinite(res.realProbability)) {
    console.error('FAILED: Audio model setup did not complete genuine CPU inference.');
    console.error('Reason:', res.verdict, '-', res.reason);
    process.exitCode = 1;
    return;
  }

  const status = await getAudioModelStatus();
  console.log('Model setup PASSED:');
  console.log('  Model:', res.modelUsed);
  console.log('  Warmup inference output:', res.verdict, `(fake=${res.fakeProbability}%, real=${res.realProbability}%)`);
  console.log('  Weights cached on disk:', status.weightsCached, '| In-memory ready:', status.ready);
}

main().catch((err) => {
  console.error('FAILED:', err?.message || err);
  process.exitCode = 1;
});
