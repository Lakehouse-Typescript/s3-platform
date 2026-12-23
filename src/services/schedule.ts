/** Runs a task again and again, never twice at the same time. */
export class Schedule {
  private timer: NodeJS.Timeout | undefined;
  private flight: Promise<void> | undefined;
  private stopped = false;

  constructor(private readonly task: () => Promise<unknown>, private readonly intervalMs: number, private readonly onError?: (error: unknown) => void) {}

  start(delayMs = this.intervalMs): void {
    if (this.stopped || this.timer) return;
    this.timer = setTimeout(() => {
      this.timer = undefined;
      void this.run().finally(() => this.start());
    }, delayMs);
    this.timer.unref();
  }

  /** Runs the task now, or waits for the run that is already going on. */
  run(): Promise<void> {
    return this.flight ??= (async () => {
      try { await this.task(); } catch (error) { this.onError?.(error); } finally { this.flight = undefined; }
    })();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    clearTimeout(this.timer);
    await this.flight;
  }
}
