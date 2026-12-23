// What is left of a directory after a power failure: whatever was not flushed is lost or not, by chance.
import { execFile, fork } from 'node:child_process';
import { mkdir, mkdtemp, readdir, readFile, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const local = (name) => fileURLToPath(new URL(name, import.meta.url));
const pageBytes = 4096;

/** Builds the library that notes what a process flushes. */
export async function buildLibrary() {
  const library = join(await mkdtemp(join(tmpdir(), 's3-platform-disk-')), 'disk.so');
  await promisify(execFile)('cc', ['-shared', '-fPIC', '-O2', '-Wall', '-o', library, local('disk.c'), '-ldl']);
  return library;
}

/** Starts to watch a directory. Everything that is there counts as flushed. Returns the environment for processes that use it. */
export async function watch(library, directory, shadow) {
  await mkdir(shadow);
  const env = { ...process.env, LD_PRELOAD: library, POWER_ROOT: directory, POWER_SHADOW: shadow };
  await new Promise((resolve, reject) => {
    const child = fork(local('settle.mjs'), [directory], { env });
    child.once('error', reject).once('exit', (code) => { if (code === 0) resolve(); else reject(new Error('Could not settle')); });
  });
  return env;
}

async function identify(path) {
  const info = await stat(path, { bigint: true });
  return { id: `${info.ino}-${info.birthtimeNs}`, type: info.isDirectory() ? 'directory' : 'file' };
}

/** What a directory tree looks like to the programs that use it. */
async function survey(path, found = new Map()) {
  const own = await identify(path);
  const names = new Map();
  found.set(own.id, { path, names });
  if (own.type === 'directory') for (const name of await readdir(path)) names.set(name, await survey(join(path, name), found).then((entry) => entry.own));
  return { own, found };
}

/** Builds the tree that is left after the power came back. */
class Remains {
  constructor(shadow, live, keep) { Object.assign(this, { shadow, live, keep }); }

  async read(id) { try { return await readFile(join(this.shadow, id)); } catch (error) { if (error.code !== 'ENOENT') throw error; } }

  async build({ id, type }, target) { await (type === 'directory' ? this.directory(id, target) : this.file(id, target)); }

  async directory(id, target) {
    await mkdir(target, { mode: 0o700 });
    const flushed = new Map(((await this.read(id)) ?? '').toString().split('\n').filter(Boolean).map((line) => {
      const [name, type, own] = line.split('\t');
      return [name, { type, id: own }];
    }));
    const current = this.live.get(id)?.names ?? new Map();
    for (const name of new Set([...flushed.keys(), ...current.keys()])) {
      const [before, after] = [flushed.get(name), current.get(name)];
      const entry = before?.id === after?.id || !this.keep() ? before : after;
      if (entry) await this.build(entry, join(target, name));
    }
  }

  async file(id, target) {
    const flushed = (await this.read(id)) ?? Buffer.alloc(0);
    const found = this.live.get(id);
    const current = found ? await readFile(found.path) : flushed;
    const result = Buffer.alloc(this.keep() ? current.length : flushed.length);
    for (let at = 0; at < result.length; at += pageBytes) {
      // Pages without data read as zeros.
      const source = this.keep() ? current : flushed;
      if (at < source.length) source.copy(result, at, at, Math.min(at + pageBytes, result.length));
    }
    await writeFile(target, result, { mode: 0o600 });
  }
}

/** Makes a directory that looks like another one after the power came back. */
export async function restorePower({ directory, shadow, target, keep }) {
  const { own, found } = await survey(directory);
  await new Remains(shadow, found, keep).build(own, target);
}
