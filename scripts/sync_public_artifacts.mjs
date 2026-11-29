import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const ROOT = process.cwd();
const RAW_DIR = path.join(ROOT, 'public', 'raw');

const SPEC_FILES = [
  'SPEC.md',
  'spec/01-bitcoin-taproot-vault-enforcement.md',
  'spec/02-btc-authorization-domain-and-spv.md',
  'spec/03-settlement-minted-zbtc-and-feeless-rails.md',
  'spec/04-bitcoin-anchoring-and-light-client.md',
  'spec/05-go-zenon-upgrade-plan.md',
];

const REVIEW_FILES = [
  'reviews/HOSTILE_REVIEW_R1.md',
  'reviews/HOSTILE_REVIEW_R2.md',
  'reviews/HOSTILE_REVIEW_R3.md',
  'reviews/HOSTILE_REVIEW_R4.md',
  'reviews/HOSTILE_REVIEW_R5.md',
  'reviews/HOSTILE_REVIEW_R6.md',
  'reviews/HOSTILE_REVIEW_R7_CONSOLIDATED.md',
  'reviews/HOSTILE_REVIEW_R8_CONSOLIDATED.md',
];

function copyFile(srcRel, dstRel) {
  const src = path.join(ROOT, srcRel);
  if (!fs.existsSync(src)) return;
  const dst = path.join(RAW_DIR, dstRel);
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
}

function verifyFrozenArchive(versionName) {
  const dir = path.join(ROOT, 'versions', versionName);
  const shaManifestPath = path.join(dir, 'SHA256SUMS.txt');
  const shaLines = fs
    .readFileSync(shaManifestPath, 'utf-8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  for (const line of shaLines) {
    const match = line.match(/^([0-9a-f]{64})\s+(.+)$/);
    if (!match) throw new Error(`Invalid versions/${versionName}/SHA256SUMS.txt line: ${line}`);
    const [, expected, rel] = match;
    const full = path.join(dir, rel);
    const actual = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
    if (actual !== expected) {
      throw new Error(`Immutable ${versionName} integrity failure for versions/${versionName}/${rel}: expected ${expected}, got ${actual}`);
    }
  }
  console.log(`Verified ${shaLines.length} immutable ${versionName} files against versions/${versionName}/SHA256SUMS.txt.`);
  return dir;
}

// 1. Verify BOTH immutable frozen archives (v0 from 7b47b8c and v1 from 6ab3999)
const v0Dir = verifyFrozenArchive('v0');
const v1Dir = verifyFrozenArchive('v1');

// 2. Sync current v2 raw files + changelog + reviews + deterministic SHA256SUMS.txt (R8-L02)
const v2PinnedFiles = [...SPEC_FILES, 'CHANGELOG.md', 'scripts/verify_spec_bounds.py', ...REVIEW_FILES];
const v2ShaLines = [];
for (const f of v2PinnedFiles) {
  copyFile(f, f);
  const digest = crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, f))).digest('hex');
  v2ShaLines.push(`${digest}  ${f}`);
}
fs.writeFileSync(path.join(RAW_DIR, 'SHA256SUMS.txt'), `${v2ShaLines.join('\n')}\n`, 'utf-8');
console.log(`Generated public/raw/SHA256SUMS.txt for ${v2ShaLines.length} current v2 files (R8-L02).`);

// 3. Sync archived v1 raw files + SHA-256 manifest
for (const f of [
  ...SPEC_FILES,
  'CHANGELOG.md',
  'scripts/verify_spec_bounds.py',
  'reviews/HOSTILE_REVIEW_R7_CONSOLIDATED.md',
  'SHA256SUMS.txt',
]) {
  copyFile(path.join('versions', 'v1', f), path.join('v1', f));
}

// 4. Sync archived v0 raw files + SHA-256 manifest
for (const f of [
  ...SPEC_FILES,
  'scripts/verify_spec_bounds.py',
  'reviews/HOSTILE_REVIEW_R1.md',
  'reviews/HOSTILE_REVIEW_R2.md',
  'reviews/HOSTILE_REVIEW_R3.md',
  'reviews/HOSTILE_REVIEW_R4.md',
  'reviews/HOSTILE_REVIEW_R5.md',
  'reviews/HOSTILE_REVIEW_R6.md',
  'SHA256SUMS.txt',
]) {
  copyFile(path.join('versions', 'v0', f), path.join('v0', f));
}

// 5. Run ALL THREE consistency & bounds checkers (v2 current, v1 archived, v0 archived)
const v2OracleOutput = execFileSync('python3', ['-I', path.join(ROOT, 'scripts', 'verify_spec_bounds.py')], {
  encoding: 'utf-8',
});
fs.writeFileSync(path.join(RAW_DIR, 'oracle-output.txt'), v2OracleOutput, 'utf-8');

const v1OracleOutput = execFileSync(
  'python3',
  ['-I', path.join(v1Dir, 'scripts', 'verify_spec_bounds.py')],
  { encoding: 'utf-8' }
);
fs.writeFileSync(path.join(RAW_DIR, 'v1', 'oracle-output.txt'), v1OracleOutput, 'utf-8');

const v0OracleOutput = execFileSync(
  'python3',
  ['-I', path.join(v0Dir, 'scripts', 'verify_spec_bounds.py')],
  { encoding: 'utf-8' }
);
fs.writeFileSync(path.join(RAW_DIR, 'v0', 'oracle-output.txt'), v0OracleOutput, 'utf-8');

// 6. Build deterministic single-fetch public/llms-full.txt (v2 current)
const llmsIndex = fs.readFileSync(path.join(ROOT, 'public', 'llms.txt'), 'utf-8').trim();
const oracleSource = fs.readFileSync(path.join(ROOT, 'scripts', 'verify_spec_bounds.py'), 'utf-8').trim();
const changelogBody = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf-8').trim();

const sections = [
  llmsIndex,
  '\n================================================================================\n# FULL NORMATIVE SPECIFICATION CORPUS — v2 (v3.1.0-rfc)\n================================================================================\n',
];

for (const rel of SPEC_FILES) {
  const body = fs.readFileSync(path.join(ROOT, rel), 'utf-8').trim();
  sections.push(`\n<!-- BEGIN FILE: ${rel} -->\n\n${body}\n\n<!-- END FILE: ${rel} -->\n`);
}

sections.push(`\n<!-- BEGIN FILE: CHANGELOG.md -->\n\n${changelogBody}\n\n<!-- END FILE: CHANGELOG.md -->\n`);

sections.push(
  `\n<!-- BEGIN FILE: scripts/verify_spec_bounds.py -->\n\n# Deterministic Consistency & Bounds Checker (\`scripts/verify_spec_bounds.py\`)\n\n\`\`\`python\n${oracleSource}\n\`\`\`\n\n<!-- END FILE: scripts/verify_spec_bounds.py -->\n`
);

sections.push(
  `\n<!-- BEGIN VERIFIED CHECKER OUTPUT -->\n\n# Verified Output of \`python3 -I scripts/verify_spec_bounds.py\`\n\n\`\`\`text\n${v2OracleOutput.trim()}\n\`\`\`\n\n<!-- END VERIFIED CHECKER OUTPUT -->\n`
);

fs.writeFileSync(path.join(ROOT, 'public', 'llms-full.txt'), sections.join('\n'), 'utf-8');
console.log('Synced public/raw/ (v2 + SHA256SUMS.txt + archived v1 + archived v0) and generated public/llms-full.txt cleanly.');
