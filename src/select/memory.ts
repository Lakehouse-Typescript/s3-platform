import { S3Error } from '../protocol/errors.js';

/** What a query may keep in memory besides the values of JavaScript, for which its thread has a limit of its own. */
export const maximumHeldBytes = 512 * 1024 ** 2;

/** Counts the memory that a query holds. Small files can claim, or unpack to, any amount. */
export class HeldMemory {
  private held = 0;

  take(bytes: number): void {
    this.held += bytes;
    if (this.held > maximumHeldBytes) throw new S3Error('OverMaxRecordSize', 'The query needs more memory than there is for one.');
  }

  give(bytes: number): void { this.held -= bytes; }
}
