/**
 * Parsing for the operator-facing environment variables.
 *
 * A malformed value must never silently disable a guard: `parseInt("abc")` is NaN, and
 * every comparison against NaN is false, so a search cap or a timeout set that way would
 * simply stop applying. These helpers fall back to the default instead, and say so once.
 */

const warned = new Set<string>();

function warnOnce(name: string, raw: string, fallback: string | number): void {
  if (warned.has(name)) return;
  warned.add(name);
  console.warn(`[REST API] Ignoring invalid ${name}=${JSON.stringify(raw)}; using ${fallback}.`);
}

/**
 * A strictly positive integer from the environment, or `fallback` when the variable is
 * unset, empty, not a plain integer, or not above zero.
 */
export function positiveIntFromEnv(
  name: string,
  fallback: number,
  env: NodeJS.ProcessEnv = process.env,
): number {
  const raw = env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  const text = raw.trim();
  const value = /^\d+$/.test(text) ? Number(text) : NaN;
  if (!Number.isSafeInteger(value) || value <= 0) {
    warnOnce(name, raw, fallback);
    return fallback;
  }
  return value;
}

// What express's body parser accepts as a size string: a number with an optional unit.
const SIZE_PATTERN = /^\d+(\.\d+)?\s*(b|kb|mb|gb|tb|pb)?$/i;

/**
 * A request-size limit in express's size format (e.g. "10mb", "512kb"), or `fallback`
 * when the variable is unset or not in that format. An unparseable limit is not refused
 * by body-parser; it quietly turns the cap off, which is the failure this guards against.
 */
export function requestSizeFromEnv(
  name: string,
  fallback: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const raw = env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  const text = raw.trim();
  if (!SIZE_PATTERN.test(text) || parseFloat(text) <= 0) {
    warnOnce(name, raw, fallback);
    return fallback;
  }
  return text;
}
