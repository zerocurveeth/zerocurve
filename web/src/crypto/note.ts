import type { Address, Hex } from 'viem';
import type { DenominationKey } from '../config/denominations';
import {
  ZERO_LEAF_HEX,
  computeCommitment,
  computeNullifierHash,
  isCanonicalDigestHex,
  randomCanonicalField8,
} from './poseidon2';

/**
 * Canonical ZeroCurve secret note format (matches `prover-wasm/src/lib.rs` bit-for-bit):
 *   zerocurve-eth-<denomination>-0x<secret64hex>-0x<nullifier64hex>
 *
 * Secret and nullifier are each 32 bytes = 8 canonical big-endian KoalaBear limbs (< 0x7f000001).
 * Commitment uses the Wave 2A domain-separated 2-permutation Poseidon2 sponge (`IV_COMMIT`).
 * Nullifier hash uses Davies-Meyer feed-forward compression bound to `(chainId, poolAddress)`.
 */
export interface ParsedZeroCurveNote {
  raw: string;
  currency: 'eth';
  denomination: DenominationKey;
  secret: Hex;
  nullifier: Hex;
  commitment: Hex;
}

export interface GeneratedZeroCurveNote extends ParsedZeroCurveNote {
  chainId: number;
  nullifierHash: Hex | null;
  poolAddress: Address | null;
  source: 'wasm' | 'local-poseidon2';
}

/**
 * Password-encrypted note backup envelope (Audit PRIV-WEB-05).
 * Deliberately omits commitment prefix, chainId, denomination, and timestamp
 * from both filename (`zerocurve-backup.enc.json`) and cleartext envelope.
 */
export interface EncryptedNoteBackup {
  format: 'zerocurve-encrypted-note-v1';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  cipher: 'AES-256-GCM';
  saltB64: string;
  ivB64: string;
  ciphertextB64: string;
}

const NOTE_REGEX = /^zerocurve-eth-(0\.01|0\.1|1|10|100)-0x([0-9a-fA-F]{64})-0x([0-9a-fA-F]{64})$/;
const ZERO_BYTES32 =
  '0x0000000000000000000000000000000000000000000000000000000000000000' as Hex;
const PBKDF2_ITERATIONS = 600_000;

export function formatZeroCurveNote(
  denomination: DenominationKey,
  secret: Hex,
  nullifier: Hex,
): string {
  const s = secret.slice(2).toLowerCase();
  const n = nullifier.slice(2).toLowerCase();
  return `zerocurve-eth-${denomination}-0x${s}-0x${n}`;
}

export function parseZeroCurveNote(input: string): ParsedZeroCurveNote {
  const trimmed = input.trim();
  const match = NOTE_REGEX.exec(trimmed);
  if (!match) {
    throw new Error(
      'Invalid note format. Expected: zerocurve-eth-<0.01|0.1|1|10|100>-0x<64 hex>-0x<64 hex>',
    );
  }

  const denomination = match[1] as DenominationKey;
  const secret = `0x${match[2].toLowerCase()}` as Hex;
  const nullifier = `0x${match[3].toLowerCase()}` as Hex;

  if (!isCanonicalDigestHex(secret)) {
    throw new Error('Note secret contains a non-canonical KoalaBear field limb (>= 0x7f000001).');
  }
  if (!isCanonicalDigestHex(nullifier)) {
    throw new Error('Note nullifier contains a non-canonical KoalaBear field limb (>= 0x7f000001).');
  }

  const commitment = computeCommitment(secret, nullifier);

  return {
    raw: formatZeroCurveNote(denomination, secret, nullifier),
    currency: 'eth',
    denomination,
    secret,
    nullifier,
    commitment,
  };
}

export function generateLocalNote(
  denomination: DenominationKey,
  chainId: number,
  poolAddress: Address | null,
): GeneratedZeroCurveNote {
  for (;;) {
    const secret = randomCanonicalField8();
    const nullifier = randomCanonicalField8();
    const commitment = computeCommitment(secret, nullifier);
    if (
      commitment.toLowerCase() === ZERO_BYTES32 ||
      commitment.toLowerCase() === ZERO_LEAF_HEX
    ) {
      continue;
    }
    const nullifierHash = poolAddress
      ? computeNullifierHash(nullifier, chainId, poolAddress)
      : null;

    return {
      raw: formatZeroCurveNote(denomination, secret, nullifier),
      currency: 'eth',
      denomination,
      chainId,
      secret,
      nullifier,
      commitment,
      nullifierHash,
      poolAddress,
      source: 'local-poseidon2',
    };
  }
}

export function deriveNoteNullifierHash(
  note: ParsedZeroCurveNote,
  chainId: number,
  poolAddress: Address,
): Hex {
  return computeNullifierHash(note.nullifier, chainId, poolAddress);
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function deriveAesKey(
  password: string,
  salt: Uint8Array,
  iterations: number,
): Promise<CryptoKey> {
  const subtle = crypto?.subtle;
  if (!subtle) {
    throw new Error(
      'WebCrypto SubtleCrypto is unavailable in this browser context (HTTPS or localhost required).',
    );
  }
  const keyMaterial = await subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * Encrypt a ZeroCurve deposit note using WebCrypto PBKDF2-SHA256 (600,000 iterations)
 * + AES-256-GCM (Audit PRIV-WEB-05). Zero cleartext metadata is leaked in the envelope.
 */
export async function encryptNoteBackup(
  note: GeneratedZeroCurveNote,
  password: string,
): Promise<EncryptedNoteBackup> {
  if (password.length < 8) {
    throw new Error('Backup passphrase must be at least 8 characters long.');
  }
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);

  const aesKey = await deriveAesKey(password, salt, PBKDF2_ITERATIONS);
  const plaintext = new TextEncoder().encode(
    JSON.stringify({
      note: note.raw,
      denomination: note.denomination,
      chainId: note.chainId,
    }),
  );
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    aesKey,
    plaintext,
  );

  return {
    format: 'zerocurve-encrypted-note-v1',
    kdf: 'PBKDF2-SHA256',
    iterations: PBKDF2_ITERATIONS,
    cipher: 'AES-256-GCM',
    saltB64: bytesToBase64(salt),
    ivB64: bytesToBase64(iv),
    ciphertextB64: bytesToBase64(new Uint8Array(cipherBuf)),
  };
}

/**
 * Decrypt a `zerocurve-backup.enc.json` encrypted note backup locally via WebCrypto.
 */
export async function decryptNoteBackup(
  rawJson: string,
  password: string,
): Promise<ParsedZeroCurveNote> {
  let parsed: EncryptedNoteBackup;
  try {
    parsed = JSON.parse(rawJson) as EncryptedNoteBackup;
  } catch {
    throw new Error('Invalid backup file: expected JSON format.');
  }

  if (
    parsed.format !== 'zerocurve-encrypted-note-v1' ||
    parsed.kdf !== 'PBKDF2-SHA256' ||
    parsed.cipher !== 'AES-256-GCM' ||
    typeof parsed.saltB64 !== 'string' ||
    typeof parsed.ivB64 !== 'string' ||
    typeof parsed.ciphertextB64 !== 'string' ||
    typeof parsed.iterations !== 'number' ||
    !Number.isSafeInteger(parsed.iterations) ||
    parsed.iterations < 100_000 ||
    parsed.iterations > 2_000_000
  ) {
    throw new Error('Unsupported or malformed ZeroCurve encrypted backup envelope.');
  }

  let salt: Uint8Array;
  let iv: Uint8Array;
  let ciphertext: Uint8Array;
  try {
    salt = base64ToBytes(parsed.saltB64);
    iv = base64ToBytes(parsed.ivB64);
    ciphertext = base64ToBytes(parsed.ciphertextB64);
  } catch {
    throw new Error('Malformed base64 encoding in encrypted backup.');
  }

  if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 16) {
    throw new Error('Invalid salt, IV, or ciphertext length in encrypted backup.');
  }
  const aesKey = await deriveAesKey(password, salt, parsed.iterations);

  let plainBuf: ArrayBuffer;
  try {
    plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      aesKey,
      ciphertext as BufferSource,
    );
  } catch {
    throw new Error('Incorrect passphrase or corrupted encrypted backup.');
  }

  const payload = JSON.parse(new TextDecoder().decode(plainBuf)) as { note?: string };
  if (!payload.note || typeof payload.note !== 'string') {
    throw new Error('Decrypted backup did not contain a valid ZeroCurve note.');
  }
  return parseZeroCurveNote(payload.note);
}

function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Primary privacy-hardened backup download (Audit PRIV-WEB-05):
 * AES-256-GCM encrypted JSON with generic filename (`zerocurve-backup.enc.json`)
 * and zero commitment/chain/timestamp metadata.
 */
export async function downloadEncryptedNoteBackup(
  note: GeneratedZeroCurveNote,
  password: string,
): Promise<void> {
  const encrypted = await encryptNoteBackup(note, password);
  const blob = new Blob([JSON.stringify(encrypted, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  triggerBlobDownload(blob, 'zerocurve-backup.enc.json');
}

/**
 * Optional plaintext backup download with generic filename (`zerocurve-note.txt`)
 * that omits commitment prefix, chain ID, denomination, and UTC creation timestamp
 * (Audit PRIV-WEB-05).
 */
export function downloadNoteBackupFile(note: GeneratedZeroCurveNote): void {
  const lines = [
    '========================================================================',
    'ZEROCURVE — PRIVATE DEPOSIT NOTE BACKUP (KEEP SECRET & OFFLINE)',
    '========================================================================',
    '',
    'WARNING: Never share this note with anyone. It is the SOLE key required',
    'to generate a post-quantum STARK proof and withdraw your ETH.',
    'If you lose this note, your funds are permanently unrecoverable.',
    '',
    `Note: ${note.raw}`,
    '',
    '========================================================================',
  ];
  const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
  triggerBlobDownload(blob, 'zerocurve-note.txt');
}
