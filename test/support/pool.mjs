// Runs a worker pool on a machine that has no room for another process for a while.
import cluster from 'node:cluster';
import { PoolConnection, WorkerPool } from '../../dist/cli/worker-pool.js';

if (cluster.isWorker) {
  const pool = new PoolConnection();
  pool.listen({ check: async () => {}, metrics: () => ({}) }, async () => { process.exit(0); }, () => {});
  pool.listening('here');
  setInterval(() => {}, 1000);
} else {
  const pool = new WorkerPool({ count: 2, onEvent: () => {}, onError: ({ message }) => { console.log(message); if (message === 'A worker could not start') process.execPath = node; } });
  await pool.start();
  const node = process.execPath;
  process.execPath = '/nowhere/node';
  cluster.settings.execPath = undefined;
  Object.values(cluster.workers)[0].process.kill('SIGKILL');
  while (Object.keys(cluster.workers).length !== 1) await new Promise((resolve) => { setTimeout(resolve, 5); });
  for (;;) {
    await new Promise((resolve) => { setTimeout(resolve, 50); });
    if (await pool.query('check').then(() => true, () => false)) break;
  }
  console.log('complete again');
  await pool.stop();
}
