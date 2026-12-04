import { createHash } from 'crypto';
import { appendFile, mkdir, readdir, rename, rm } from 'fs/promises';
import { join } from 'path';
import { positiveIntFromEnv } from './envConfig';

interface AuditEntry {
  ts: string;
  requestId: string;
  method: string;
  path: string;
  status: number;
  tokenHash: string;
  durationMs: number;
}

const LOG_NAME = '.local-rest-api-audit.log';

// The request path is chosen by the caller, and the log records requests that were
// refused before authentication, so it is capped: an unauthenticated client must not be
// able to put kilobytes of its choosing into every line.
const MAX_PATH_LENGTH = 256;

/**
 * Append-only NDJSON log of every HTTP request (M-04).
 *
 * It is meant to live in the plugin's own directory under the configuration folder, which
 * the API refuses to serve, rather than in the vault where an authenticated client could
 * read, overwrite or delete it through `/vault/`. Writes are serialised so rotation cannot
 * race, a failed write never rejects into the request path, and only a bounded number of
 * rotated files is kept.
 */
export class AuditLogger {
  private logPath: string;
  private dir: string;
  private maxEntries: number;
  private maxBackups: number;
  private lineCount = 0;
  private enabled: boolean;
  private queue: Promise<void> = Promise.resolve();
  private failureReported = false;

  /** @param dir Directory holding the log. An empty string disables logging. */
  constructor(dir: string) {
    this.dir = dir;
    this.logPath = join(dir, LOG_NAME);
    this.maxEntries = positiveIntFromEnv('OBSIDIAN_AUDIT_MAX_ENTRIES', 10000);
    this.maxBackups = positiveIntFromEnv('OBSIDIAN_AUDIT_MAX_BACKUPS', 3);
    this.enabled = dir !== '' && process.env.OBSIDIAN_AUDIT_LOG !== 'false';
  }

  hashToken(token: string): string {
    return createHash('sha256').update(token).digest('hex').substring(0, 16);
  }

  /** Queue an entry for writing. Resolves when it is on disk; never rejects. */
  log(entry: AuditEntry): Promise<void> {
    if (!this.enabled) return Promise.resolve();
    const bounded: AuditEntry =
      entry.path.length > MAX_PATH_LENGTH
        ? { ...entry, path: entry.path.slice(0, MAX_PATH_LENGTH) + '…' }
        : entry;
    this.queue = this.queue.then(() => this.write(bounded)).catch((e) => this.reportFailure(e));
    return this.queue;
  }

  /** Resolves once every entry queued so far has been written (or has failed). */
  flush(): Promise<void> {
    return this.queue;
  }

  private async write(entry: AuditEntry): Promise<void> {
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    await appendFile(this.logPath, JSON.stringify(entry) + '\n', { mode: 0o600 });
    this.lineCount++;
    if (this.lineCount >= this.maxEntries) await this.rotate();
  }

  private async rotate(): Promise<void> {
    await rename(this.logPath, `${this.logPath}.${Date.now()}.bak`);
    this.lineCount = 0;
    const backups = (await readdir(this.dir))
      .filter((name) => name.startsWith(`${LOG_NAME}.`) && name.endsWith('.bak'))
      .sort(); // the timestamp is fixed-width for centuries, so name order is age order
    for (const stale of backups.slice(0, Math.max(0, backups.length - this.maxBackups))) {
      await rm(join(this.dir, stale), { force: true });
    }
  }

  // One notice per session: an unwritable log directory would otherwise print a line per request.
  private reportFailure(error: unknown): void {
    if (this.failureReported) return;
    this.failureReported = true;
    console.error('[REST API] Could not write the audit log; further failures are not reported.', error);
  }
}
