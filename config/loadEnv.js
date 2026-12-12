import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_ENV_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '.env');

/**
 * Parses and loads a `.env` file into `process.env` without overwriting
 * variables that are already set in the host environment.
 */
export function loadEnvFile(envPath = DEFAULT_ENV_PATH, targetEnv = process.env) {
  if (!fs.existsSync(envPath)) return { loaded: false, keys: [] };

  const raw = fs.readFileSync(envPath, 'utf8').replace(/^\uFEFF/, '');
  const loadedKeys = [];

  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    const cleanLine = line.startsWith('export ') ? line.slice(7).trim() : line;
    const eqIdx = cleanLine.indexOf('=');
    if (eqIdx <= 0) continue;

    const key = cleanLine.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;

    let val = cleanLine.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    } else {
      const commentIdx = val.indexOf(' #');
      if (commentIdx !== -1) val = val.slice(0, commentIdx).trim();
    }

    if (targetEnv[key] === undefined) {
      targetEnv[key] = val;
      loadedKeys.push(key);
    }
  }

  return { loaded: true, keys: loadedKeys };
}

loadEnvFile();
