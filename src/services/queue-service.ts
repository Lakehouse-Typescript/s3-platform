import { createHash } from 'node:crypto';
import type { DocumentStore } from './documents.js';

/**
 * Works through queues in the store, one for each target. Of all processes on a directory only one works
 * for a target, so its work happens in order. Another one takes over when that process ends.
 */
export abstract class QueueService {
  private readonly running = new Map<string, Promise<void>>();
  private readonly claims = new Map<string, { release(): void }>();
  private readonly bells = new Map<string, () => void>();
  private readonly stopping = new AbortController();
  private timer: NodeJS.Timeout | undefined;
  private looking: NodeJS.Immediate | undefined;

  protected constructor(
    private readonly role: string, private readonly claimant: Pick<DocumentStore, 'claim'>, private readonly intervalMs = 1000,
    protected readonly report: (error: unknown) => void = () => {},
  ) {}

  /** The targets that something waits for. */
  protected abstract waiting(): readonly string[];
  /** Works until nothing is left for a target, or until the signal. */
  protected abstract drain(target: string): Promise<void>;

  /** Ends all work when the service stops. */
  protected get signal(): AbortSignal { return this.stopping.signal; }

  start(): void {
    this.timer ??= setInterval(() => { this.wake(); }, this.intervalMs).unref();
    this.wake();
  }

  async stop(): Promise<void> {
    clearInterval(this.timer);
    clearImmediate(this.looking);
    this.stopping.abort();
    await Promise.all(this.running.values());
    for (const claim of this.claims.values()) claim.release();
    this.claims.clear();
  }

  /** Looks for work now. Calling it after a change saves the wait for the next regular look. */
  wake(): void {
    if (!this.timer || this.signal.aborted) return;
    // Many changes at once need only one look.
    this.looking ??= setImmediate(() => {
      this.looking = undefined;
      try { this.look(); } catch (error) { this.report(error); }
    });
  }

  private look(): void {
    for (const target of this.waiting()) {
      if (this.running.has(target)) this.bells.get(target)?.();
      else if (this.mine(target)) {
        this.running.set(target, this.drain(target).catch(this.report).finally(() => { this.running.delete(target); this.bells.delete(target); }));
      }
    }
  }

  private mine(target: string): boolean {
    if (this.claims.has(target)) return true;
    const claim = this.claimant.claim(`${this.role}-${createHash('sha256').update(target).digest('hex').slice(0, 16)}`);
    if (claim) this.claims.set(target, claim);
    return claim !== undefined;
  }

  /** Resolves when there may be something new for a target that is being worked for. */
  protected news(target: string): Promise<void> { return new Promise((resolve) => { this.bells.set(target, resolve); }); }

  /** Waits, but not longer than the service runs. */
  protected pause(milliseconds: number): Promise<void> {
    return new Promise((resolve) => {
      const done = () => { clearTimeout(timer); this.signal.removeEventListener('abort', done); resolve(); };
      const timer = setTimeout(done, milliseconds);
      timer.unref();
      if (this.signal.aborted) done(); else this.signal.addEventListener('abort', done);
    });
  }
}
