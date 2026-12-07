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
  return redactSensitiveMessage(value);
}

/**
 * Defense-in-depth redaction for operational log scalars and fatal startup errors:
 * strips URLs (which may contain RPC API keys or credentials) and long hex strings (> 40 hex chars).
 */
export function redactSensitiveMessage(value: string): string {
  const withoutUrls = value.replace(/https?:\/\/[^\s"'`]+/gi, '[redacted-url]');
  const withoutLongHex = withoutUrls.replace(/0x[0-9a-fA-F]{41,}/g, '[redacted-hex]');
  return withoutLongHex.length > 120 ? withoutLongHex.slice(0, 120) : withoutLongHex;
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
