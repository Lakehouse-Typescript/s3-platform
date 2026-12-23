import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const manifest = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8'));
const entries = Object.entries(manifest.bin ?? {});
if (entries.length === 0) throw new Error('The package must publish at least one executable.');
for (const [name, target] of entries) {
  if (typeof target !== 'string' || target.startsWith('./') || target.startsWith('/')) {
    throw new Error(`The ${name} executable must use an npm-safe relative path, received ${String(target)}`);
  }
}

const result = spawnSync('npm', ['pack', '--dry-run', '--json'], {
  cwd: root,
  encoding: 'utf8',
  maxBuffer: 10 * 1024 * 1024,
});
if (result.error) throw result.error;
const output = [result.stdout, result.stderr].filter(Boolean).join('\n');
if (result.status !== 0) throw new Error(`npm pack failed with exit code ${String(result.status)}\n${output}`);
if (/invalid and removed/u.test(output)) throw new Error(`npm removed a package entry during pack\n${output}`);

const reports = JSON.parse(result.stdout ?? '[]');
const files = new Set((reports[0]?.files ?? []).map((file) => file.path));
for (const [name, target] of entries) {
  if (!files.has(target)) throw new Error(`The packed archive does not include ${name} target ${target}`);
}
if ([...files].some((path) => /(^|\/)(?:tests?|benchmarks?|coverage)(?:\/|$)/u.test(path))) {
  throw new Error('The packed archive contains test or benchmark files.');
}

console.log(`${manifest.name} package includes its executable targets and excludes tests.`);
