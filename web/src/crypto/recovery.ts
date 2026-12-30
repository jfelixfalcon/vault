import {
  asBuf,
  concatBytes,
  equalBytes,
  fromBase64,
  generateUUID,
  randomBytes,
  toBase64,
  toHex,
  utf8Encode,
  zeroize,
} from './encoding';
import { sha256Sync } from './sha256';
import type { KeySlot } from '../types';

const RECOVERY_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const RECOVERY_PREFIX = 'EVK1';
const RECOVERY_RAW_LEN = 32;
const RECOVERY_CHECK_LEN = 3;
const RECOVERY_CHAR_LEN = 56;
export const DEFAULT_PBKDF2_ITERATIONS = 600000;

function recoveryChecksum(raw32: Uint8Array): Uint8Array {
  return sha256Sync(concatBytes(utf8Encode('evlt-rk1-checksum:'), raw32));
}

export function recoveryKeyFingerprint(raw32: Uint8Array): string {
  const sum = sha256Sync(concatBytes(utf8Encode('evlt-rk1-fp:'), raw32));
  return toHex(sum.subarray(0, 8)).toUpperCase();
}

function encodeBase32Unambiguous(data: Uint8Array): string {
  let out = '';
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < data.length; i++) {
    acc = (acc << 8) | data[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += RECOVERY_ALPHABET[(acc >>> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    out += RECOVERY_ALPHABET[(acc << (5 - bits)) & 0x1f];
  }
  return out;
}

function decodeBase32Unambiguous(s: string): Uint8Array<ArrayBuffer> {
  const bytes: number[] = [];
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const idx = RECOVERY_ALPHABET.indexOf(ch);
    if (idx < 0) {
      throw new Error(
        `Invalid character "${ch}" at position ${i + 1} (remember 0/O and 1/I/L are never used in recovery keys).`
      );
    }
    acc = (acc << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((acc >>> bits) & 0xff);
    }
  }
  const out = new Uint8Array(new ArrayBuffer(bytes.length));
  out.set(bytes);
  return out;
}

export function formatRecoveryKey(raw32: Uint8Array): string {
  if (raw32.length !== RECOVERY_RAW_LEN) {
    throw new Error('Recovery key must be 32 bytes');
  }
  const check = recoveryChecksum(raw32).subarray(0, RECOVERY_CHECK_LEN);
  const payload = concatBytes(raw32, check);
  const chars = encodeBase32Unambiguous(payload);
  const groups = [RECOVERY_PREFIX];
  for (let i = 0; i < chars.length; i += 4) {
    groups.push(chars.slice(i, i + 4));
  }
  return groups.join('-');
}

export function generateRecoveryKey(): {
  raw: Uint8Array<ArrayBuffer>;
  formatted: string;
  fingerprint: string;
} {
  const raw = randomBytes(RECOVERY_RAW_LEN);
  return {
    raw,
    formatted: formatRecoveryKey(raw),
    fingerprint: recoveryKeyFingerprint(raw),
  };
}

export function parseRecoveryKey(input: string): Uint8Array<ArrayBuffer> {
  let clean = input.trim().toUpperCase().replace(/[\s-]+/g, '');
  if (clean.startsWith(RECOVERY_PREFIX)) {
    clean = clean.slice(RECOVERY_PREFIX.length);
  }
  if (clean.length !== RECOVERY_CHAR_LEN) {
    throw new Error(
      `Recovery key length invalid: expected ${RECOVERY_CHAR_LEN} characters after ${RECOVERY_PREFIX}- prefix, got ${clean.length}.`
    );
  }
  const payload = decodeBase32Unambiguous(clean);
  const raw = payload.subarray(0, RECOVERY_RAW_LEN);
  const givenCheck = payload.subarray(RECOVERY_RAW_LEN, RECOVERY_RAW_LEN + RECOVERY_CHECK_LEN);
  const expectedCheck = recoveryChecksum(raw).subarray(0, RECOVERY_CHECK_LEN);
  if (!equalBytes(givenCheck, expectedCheck)) {
    throw new Error('Recovery key checksum failed — please double-check every 4-character block for a typo.');
  }
  return asBuf(raw);
}

export async function derivePBKDF2Key(
  passwordBytes: Uint8Array,
  salt: Uint8Array,
  iterations: number
): Promise<Uint8Array<ArrayBuffer>> {
  const baseKey = await crypto.subtle.importKey('raw', asBuf(passwordBytes), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt: asBuf(salt),
      iterations,
    },
    baseKey,
    256
  );
  return new Uint8Array(bits);
}

export function slotAAD(vaultId: string, slotId: string, slotType: string): Uint8Array<ArrayBuffer> {
  return utf8Encode(`evlt-v1-slot:${vaultId}:${slotId}:${slotType}`);
}

export async function wrapVMKWithKEK(
  vmk: Uint8Array,
  kek: Uint8Array,
  vaultId: string,
  slotId: string,
  slotType: string
): Promise<{ wrapped_vmk_b64: string; wrap_iv_b64: string }> {
  const key = await crypto.subtle.importKey('raw', asBuf(kek), { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: slotAAD(vaultId, slotId, slotType) },
    key,
    asBuf(vmk)
  );
  return {
    wrapped_vmk_b64: toBase64(new Uint8Array(ct)),
    wrap_iv_b64: toBase64(iv),
  };
}

export async function unwrapVMKWithKEK(
  slot: KeySlot,
  kek: Uint8Array,
  vaultId: string
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey('raw', asBuf(kek), { name: 'AES-GCM' }, false, ['decrypt']);
  const iv = fromBase64(slot.wrap_iv_b64);
  const ct = fromBase64(slot.wrapped_vmk_b64);
  try {
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: slotAAD(vaultId, slot.slot_id, slot.slot_type) },
      key,
      ct
    );
    const out = new Uint8Array(pt);
    if (out.length !== 32) throw new Error('Invalid VMK length');
    return out;
  } catch {
    throw new Error('Cryptographic authentication failed — wrong key or tampered key slot.');
  }
}

export async function createRecoveryKeySlot(
  vmk: Uint8Array,
  rawRecoveryKey: Uint8Array,
  vaultId: string,
  label = 'Printed Fallback Recovery Kit',
  iterations = DEFAULT_PBKDF2_ITERATIONS
): Promise<KeySlot> {
  const slotId = generateUUID();
  const kdfSalt = randomBytes(32);
  const kek = await derivePBKDF2Key(rawRecoveryKey, kdfSalt, iterations);
  try {
    const { wrapped_vmk_b64, wrap_iv_b64 } = await wrapVMKWithKEK(
      vmk,
      kek,
      vaultId,
      slotId,
      'recovery_key'
    );
    return {
      slot_id: slotId,
      slot_type: 'recovery_key',
      label,
      key_fingerprint: recoveryKeyFingerprint(rawRecoveryKey),
      kdf: 'PBKDF2-SHA256',
      kdf_iterations: iterations,
      kdf_salt_b64: toBase64(kdfSalt),
      wrapped_vmk_b64,
      wrap_iv_b64,
    };
  } finally {
    zeroize(kek);
  }
}

export async function unwrapVMKWithRecoveryKey(
  slots: KeySlot[],
  vaultId: string,
  recoveryKeyInput: string
): Promise<{ vmk: Uint8Array<ArrayBuffer>; slot: KeySlot }> {
  const rawKey = parseRecoveryKey(recoveryKeyInput);
  try {
    const recoverySlots = slots.filter((s) => s.slot_type === 'recovery_key');
    if (recoverySlots.length === 0) {
      throw new Error('No fallback recovery key slot exists for this vault/archive.');
    }
    for (const slot of recoverySlots) {
      const kdfSalt = fromBase64(slot.kdf_salt_b64);
      const kek = await derivePBKDF2Key(rawKey, kdfSalt, slot.kdf_iterations || DEFAULT_PBKDF2_ITERATIONS);
      try {
        const vmk = await unwrapVMKWithKEK(slot, kek, vaultId);
        return { vmk, slot };
      } catch {
        // Try next recovery slot if rotated
      } finally {
        zeroize(kek);
      }
    }
    throw new Error('Recovery key is valid in format, but does not match this vault or archive.');
  } finally {
    zeroize(rawKey);
  }
}
