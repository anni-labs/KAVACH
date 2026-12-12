import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const SKIP_DIRS = new Set(['node_modules', '.git', 'data', '.cache', 'models', 'backups', 'coverage', 'tmp', 'temp']);

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (full.endsWith(path.join('public', 'vendor'))) continue;
      walkFiles(full, out);
    } else if (entry.isFile() && /\.(?:js|mjs)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

const files = walkFiles(ROOT).sort();
if (!files.length) throw new Error('No JavaScript files found for syntax check.');

const staticViolations = [];
const FORBIDDEN_PATTERNS = [
  { name: 'unsafe-innerHTML', re: /\.innerHTML\s*=/ },
  { name: 'dynamic-eval', re: /\beval\s*\(/ },
  { name: 'dynamic-Function', re: /\bnew\s+Function\s*\(/ },
  { name: 'document-write', re: /\bdocument\.write\s*\(/ },
  { name: 'leaked-google-api-key', re: /AIza[0-9A-Za-z_-]{35}/ },
  { name: 'leaked-github-pat', re: /ghp_[0-9A-Za-z]{30,}/ }
];

for (const file of files) {
  const rel = path.relative(ROOT, file).replace(/\\/g, '/');
  execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });

  // Skip self-referential pattern table in this checker script
  if (rel === 'scripts/check-syntax.mjs') continue;
  const content = fs.readFileSync(file, 'utf8');
  for (const rule of FORBIDDEN_PATTERNS) {
    if (rule.re.test(content)) {
      staticViolations.push(`${rel}: matched forbidden static rule ${rule.name}`);
    }
  }
}

// Verify pinned self-hosted vendor bundle SRI hashes match public/index.html
const indexHtml = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
const vendorMatches = [...indexHtml.matchAll(/src="(\/vendor\/[^"]+)"[^>]*integrity="(sha384-[^"]+)"/g)];
if (vendorMatches.length < 3) {
  staticViolations.push(`public/index.html: expected >= 3 pinned /vendor/* scripts with SRI hashes, found ${vendorMatches.length}`);
}
for (const [, srcPath, expectedSri] of vendorMatches) {
  const diskPath = path.join(ROOT, 'public', srcPath.replace(/^\/+/, ''));
  if (!fs.existsSync(diskPath)) {
    staticViolations.push(`Missing pinned vendor asset: ${diskPath}`);
    continue;
  }
  const actualSri = 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(diskPath)).digest('base64');
  if (actualSri !== expectedSri) {
    staticViolations.push(`SRI mismatch for ${srcPath}: expected ${expectedSri}, got ${actualSri}`);
  }
}

if (staticViolations.length) {
  console.error('Static security violations detected:\n - ' + staticViolations.join('\n - '));
  process.exit(1);
}

console.log(`Syntax & static security checks passed (${files.length} JS/MJS files, ${vendorMatches.length} verified vendor SRI hashes).`);
