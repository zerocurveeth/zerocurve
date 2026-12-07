export type LogLevel = 'info' | 'warn' | 'error';

/**
 * Strictly allowlisted operational fields.
 * Client IP addresses, forwarded headers, User-Agent, recipient addresses,
 * proof payloads, roots, and nullifier hashes are NEVER accepted or emitted.
 */
export interface SafeLogFields {
  host?: string;
  port?: number;
  chainId?: number;
  relayerAddress?: string;
  poolCount?: number;
  feeBps?: number;
  statusCode?: number;
  reason?: string;
  poolAddress?: string;
  proofBytes?: number;
  gasLimit?: string;
  signal?: string;
}

export interface PrivacyLogger {
  info(event: string, fields?: SafeLogFields): void;
  warn(event: string, fields?: SafeLogFields): void;
  error(event: string, fields?: SafeLogFields): void;
}

const ALLOWED_FIELD_KEYS: ReadonlyArray<keyof SafeLogFields> = [
  'host',
  'port',
  'chainId',
  'relayerAddress',
  'poolCount',
  'feeBps',
  'statusCode',
  'reason',
  'poolAddress',
  'proofBytes',
  'gasLimit',
  'signal',
];

function sanitizeScalar(value: string | number): string | number {
  if (typeof value === 'number') return value;
  // Defense-in-depth: redact any long hex string (> 42 chars, e.g. 64-char private keys or proofs)
  if (/0x[0-9a-fA-F]{41,}/.test(value)) {
    return '[redacted-hex]';
  }
  return value.length > 120 ? value.slice(0, 120) : value;
}

export function createPrivacyLogger(
  sink: (line: string) => void = (line) => {
    process.stdout.write(`${line}\n`);
  },
): PrivacyLogger {
  const emit = (level: LogLevel, event: string, fields?: SafeLogFields): void => {
    const record: Record<string, string | number> = {
      ts: new Date().toISOString(),
      level,
      event: sanitizeScalar(event),
    };

    if (fields) {
      for (const key of ALLOWED_FIELD_KEYS) {
        const val = fields[key];
        if (val !== undefined) {
          record[key] = sanitizeScalar(val);
        }
      }
    }

    sink(JSON.stringify(record));
  };

  return {
    info: (event, fields) => emit('info', event, fields),
    warn: (event, fields) => emit('warn', event, fields),
    error: (event, fields) => emit('error', event, fields),
  };
}
