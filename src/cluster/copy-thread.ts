import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { workerData } from 'node:worker_threads';
import { metadataFile } from '../storage/schema.js';

/** Copies the database while the server goes on. The copy has the state of one moment. */
const { directory, path } = workerData as { directory: string; path: string };
const db = new DatabaseSync(join(directory, metadataFile), { readOnly: true });
db.exec('PRAGMA busy_timeout=30000');
db.prepare('VACUUM INTO ?').run(path);
db.close();
