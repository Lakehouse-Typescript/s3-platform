import { createHash, type Hash } from 'node:crypto';
import { createChecksum, type ChecksumAlgorithm } from './checksums.js';

/** Computes checksums of a stream, and the SHA-256 of each of its sections if they are signed. */
export class Digests {
  private readonly checksums: readonly (readonly [ChecksumAlgorithm, ReturnType<typeof createChecksum>])[];
  private section: Hash | undefined;

  constructor(algorithms: readonly ChecksumAlgorithm[], private readonly sections: boolean) {
    this.checksums = algorithms.map((algorithm) => [algorithm, createChecksum(algorithm)]);
  }

  update(bytes: Uint8Array): void {
    for (const [, checksum] of this.checksums) checksum.update(bytes);
    if (this.sections) (this.section ??= createHash('sha256')).update(bytes);
  }

  endSection(): string {
    const section = this.section ?? createHash('sha256');
    this.section = undefined;
    return section.digest('hex');
  }

  finish(): readonly (readonly [ChecksumAlgorithm, Uint8Array])[] {
    return this.checksums.map(([algorithm, checksum]) => [algorithm, checksum.digest()]);
  }
}
