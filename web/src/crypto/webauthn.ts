import { api } from '../api';
import type { EvltHeader, KeySlot, KeySlotRecord } from '../types';
import {
  asBuf,
  fromBase64,
  fromBase64Url,
  generateUUID,
  randomBytes,
  toBase64,
  toBase64Url,
  toHex,
  utf8Encode,
  zeroize,
} from './encoding';
import { hkdfSha256, verifyVMKCheck } from './evlt';
import {
  DEFAULT_PBKDF2_ITERATIONS,
  derivePBKDF2Key,
  unwrapVMKWithKEK,
  wrapVMKWithKEK,
} from './recovery';
import { sha256Sync } from './sha256';

export interface WebAuthnCapabilities {
  isSecureContext: boolean;
  webAuthnSupported: boolean;
  isLocalhostOrHTTPS: boolean;
  likelySupportsPRF: boolean;
  note: string;
}

export function detectWebAuthnCapabilities(): WebAuthnCapabilities {
  const isSecureContext = typeof window !== 'undefined' && window.isSecureContext;
  const webAuthnSupported =
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator.credentials?.create === 'function';
  const host = typeof window !== 'undefined' ? window.location.hostname : '';
  const proto = typeof window !== 'undefined' ? window.location.protocol : '';
  const isLocalhostOrHTTPS = proto === 'https:' || host === 'localhost' || host === '127.0.0.1';
  const isIPAddress = /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':');

  let note = 'Ready for YubiKey 5 Series / FIDO2 CTAP2 PRF hardware encryption.';
  if (!isSecureContext || !webAuthnSupported) {
    note = 'WebAuthn requires HTTPS (or localhost) in a modern Chromium, Safari, or Firefox browser.';
  } else if (isIPAddress && host !== '127.0.0.1') {
    note = `Accessing via raw IP (${host}) restricts WebAuthn FIDO2. Use a DNS hostname (e.g. https://vault.local) or localhost.`;
  }

  return {
    isSecureContext,
    webAuthnSupported,
    isLocalhostOrHTTPS,
    likelySupportsPRF: isSecureContext && webAuthnSupported && !isIPAddress,
    note,
  };
}

// --- Convert server JSON WebAuthn options <-> Browser ArrayBuffer format ---

function prepareCreationOptions(pub: Record<string, unknown>, prfSalt?: Uint8Array<ArrayBuffer>): PublicKeyCredentialCreationOptions {
  const user = pub.user as Record<string, unknown>;
  const exclude = (pub.excludeCredentials as Array<Record<string, unknown>> | undefined) ?? [];

  const extensions: Record<string, unknown> = {
    credProps: true,
    prf: prfSalt ? { eval: { first: prfSalt } } : {},
  };

  return {
    ...(pub as unknown as PublicKeyCredentialCreationOptions),
    challenge: fromBase64Url(String(pub.challenge)),
    user: {
      ...(user as unknown as PublicKeyCredentialUserEntity),
      id: fromBase64Url(String(user.id)),
    },
    excludeCredentials: exclude.map((c) => ({
      type: (c.type as PublicKeyCredentialType) || 'public-key',
      id: fromBase64Url(String(c.id)),
      transports: c.transports as AuthenticatorTransport[] | undefined,
    })),
    extensions: extensions as AuthenticationExtensionsClientInputs,
  };
}

function prepareRequestOptions(
  pub: Record<string, unknown>,
  prfSaltsByCred?: Record<string, string>,
  singlePrfSalt?: Uint8Array<ArrayBuffer>
): PublicKeyCredentialRequestOptions {
  const allow = (pub.allowCredentials as Array<Record<string, unknown>> | undefined) ?? [];

  const extensions: Record<string, unknown> = {};
  if (singlePrfSalt) {
    extensions.prf = { eval: { first: singlePrfSalt } };
  } else if (prfSaltsByCred && Object.keys(prfSaltsByCred).length > 0) {
    const evalByCredential: Record<string, { first: Uint8Array<ArrayBuffer> }> = {};
    for (const [credId, saltB64] of Object.entries(prfSaltsByCred)) {
      evalByCredential[credId] = { first: fromBase64(saltB64) };
    }
    extensions.prf = { evalByCredential };
  }

  return {
    ...(pub as unknown as PublicKeyCredentialRequestOptions),
    challenge: fromBase64Url(String(pub.challenge)),
    allowCredentials: allow.map((c) => ({
      type: (c.type as PublicKeyCredentialType) || 'public-key',
      id: fromBase64Url(String(c.id)),
      transports: c.transports as AuthenticatorTransport[] | undefined,
    })),
    ...(Object.keys(extensions).length > 0
      ? { extensions: extensions as AuthenticationExtensionsClientInputs }
      : {}),
  };
}

/**
 * Serializes a PublicKeyCredential for server verification while STRIPPING any PRF secret output!
 * The PRF secret must NEVER leave browser memory.
 */
function serializeAttestationStrippingPRF(cred: PublicKeyCredential): Record<string, unknown> {
  const resp = cred.response as AuthenticatorAttestationResponse;
  const transports = typeof resp.getTransports === 'function' ? resp.getTransports() : undefined;
  return {
    id: cred.id,
    rawId: toBase64Url(new Uint8Array(cred.rawId)),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    response: {
      attestationObject: toBase64Url(new Uint8Array(resp.attestationObject)),
      clientDataJSON: toBase64Url(new Uint8Array(resp.clientDataJSON)),
      transports,
    },
    clientExtensionResults: {}, // Explicitly strip PRF secret before sending to server!
  };
}

function serializeAssertionStrippingPRF(cred: PublicKeyCredential): Record<string, unknown> {
  const resp = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: toBase64Url(new Uint8Array(cred.rawId)),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    response: {
      authenticatorData: toBase64Url(new Uint8Array(resp.authenticatorData)),
      clientDataJSON: toBase64Url(new Uint8Array(resp.clientDataJSON)),
      signature: toBase64Url(new Uint8Array(resp.signature)),
      userHandle: resp.userHandle ? toBase64Url(new Uint8Array(resp.userHandle)) : undefined,
    },
    clientExtensionResults: {}, // CRITICAL: Strip PRF output so server never sees hardware key material!
  };
}

interface PRFExtensionResult {
  enabled?: boolean;
  results?: { first?: ArrayBuffer | ArrayBufferView };
}

function extractPRFResult(cred: PublicKeyCredential): { enabled: boolean; first?: Uint8Array<ArrayBuffer> } {
  const ext = cred.getClientExtensionResults() as { prf?: PRFExtensionResult };
  const prf = ext?.prf;
  if (!prf) return { enabled: false };
  const raw = prf.results?.first;
  let first: Uint8Array<ArrayBuffer> | undefined;
  if (raw instanceof ArrayBuffer) {
    first = new Uint8Array(raw.slice(0));
  } else if (raw && ArrayBuffer.isView(raw)) {
    first = asBuf(new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength));
  }
  return {
    enabled: Boolean(prf.enabled || first),
    first,
  };
}

export interface PendingHardwareGateEnrollment {
  challengeId: string;
  label: string;
  credentialJSON: Record<string, unknown>;
  credIdB64Url: string;
}

export type EnrollYubiKeyResult =
  | { status: 'enrolled'; slot: KeySlotRecord; mode: 'yubikey_prf' }
  | { status: 'prf_unsupported'; pending: PendingHardwareGateEnrollment };

/**
 * Enrolls a hardware YubiKey using WebAuthn FIDO2 + CTAP2 PRF (`hmac-secret`).
 * If the YubiKey/browser reports PRF support, derives a hardware-backed KEK via HKDF-SHA256
 * inside the browser, wraps the VMK, zeroizes intermediate buffers, and submits the verified
 * attestation + encrypted key slot to the server.
 */
export async function enrollYubiKey(opts: {
  label: string;
  attachment: 'cross-platform' | 'any';
  userVerification: 'preferred' | 'required';
  vmk: Uint8Array;
  vaultId: string;
  onStatus?: (msg: string) => void;
}): Promise<EnrollYubiKeyResult> {
  opts.onStatus?.('Requesting WebAuthn registration challenge...');
  const begin = await api.webAuthnRegisterBegin({
    attachment: opts.attachment,
    user_verification: opts.userVerification,
  });

  const prfSalt = randomBytes(32);
  const creationOptions = prepareCreationOptions(begin.publicKey, prfSalt);

  opts.onStatus?.('Touch your YubiKey to register hardware credential...');
  const cred = (await navigator.credentials.create({
    publicKey: creationOptions,
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error('YubiKey registration was cancelled.');
  }

  const credIdB64Url = toBase64Url(new Uint8Array(cred.rawId));
  const serializedAttestation = serializeAttestationStrippingPRF(cred);
  const prfRes = extractPRFResult(cred);

  if (!prfRes.enabled) {
    return {
      status: 'prf_unsupported',
      pending: {
        challengeId: begin.challenge_id,
        label: opts.label,
        credentialJSON: serializedAttestation,
        credIdB64Url,
      },
    };
  }

  // Some browsers report prf.enabled=true on create() but require a quick get() touch to evaluate PRF.
  let prfOutput = prfRes.first;
  if (!prfOutput) {
    opts.onStatus?.('Touch your YubiKey once more to derive the hardware PRF encryption key...');
    const rpId = String((begin.publicKey.rp as Record<string, unknown>)?.id || window.location.hostname);
    const evalCred = (await navigator.credentials.get({
      publicKey: {
        challenge: randomBytes(32),
        rpId,
        allowCredentials: [{ type: 'public-key', id: new Uint8Array(cred.rawId) }],
        userVerification: opts.userVerification,
        extensions: { prf: { eval: { first: prfSalt } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!evalCred) {
      throw new Error('YubiKey PRF derivation was cancelled.');
    }
    const evalRes = extractPRFResult(evalCred);
    prfOutput = evalRes.first;
  }

  if (!prfOutput || prfOutput.length < 32) {
    return {
      status: 'prf_unsupported',
      pending: {
        challengeId: begin.challenge_id,
        label: opts.label,
        credentialJSON: serializedAttestation,
        credIdB64Url,
      },
    };
  }

  const kdfSalt = randomBytes(32);
  const slotId = generateUUID();
  const kek = await hkdfSha256(prfOutput, kdfSalt, 'evlt-v1-yubikey-prf-kek', 32);
  try {
    const { wrapped_vmk_b64, wrap_iv_b64 } = await wrapVMKWithKEK(
      opts.vmk,
      kek,
      opts.vaultId,
      slotId,
      'yubikey_prf'
    );
    const fp = toHex(sha256Sync(utf8Encode(credIdB64Url)).subarray(0, 8)).toUpperCase();
    const keySlot: KeySlot = {
      slot_id: slotId,
      slot_type: 'yubikey_prf',
      label: opts.label,
      key_fingerprint: fp,
      credential_id_b64: credIdB64Url,
      prf_salt_b64: toBase64(prfSalt),
      kdf: 'HKDF-SHA256',
      kdf_salt_b64: toBase64(kdfSalt),
      wrapped_vmk_b64,
      wrap_iv_b64,
    };

    opts.onStatus?.('Verifying WebAuthn attestation & sealing YubiKey slot...');
    const finished = await api.webAuthnRegisterFinish({
      challenge_id: begin.challenge_id,
      label: opts.label,
      prf_supported: true,
      credential: serializedAttestation,
      key_slot: keySlot,
    });
    return { status: 'enrolled', slot: finished.key_slot, mode: 'yubikey_prf' };
  } finally {
    zeroize(prfOutput);
    zeroize(kek);
  }
}

/**
 * Completes enrollment in Hardware-Gated Passphrase Mode when an older YubiKey or browser
 * does not support CTAP2 PRF. Unlocking still requires a live server-verified FIDO2 YubiKey touch
 * before the wrapped key slot is released, plus the local passphrase to unwrap the VMK.
 */
export async function completeHardwareGatedEnrollment(opts: {
  pending: PendingHardwareGateEnrollment;
  passphrase: string;
  vmk: Uint8Array;
  vaultId: string;
}): Promise<KeySlotRecord> {
  if (opts.passphrase.length < 10) {
    throw new Error('Hardware-gated passphrase must be at least 10 characters.');
  }
  const slotId = generateUUID();
  const kdfSalt = randomBytes(32);
  const kek = await derivePBKDF2Key(utf8Encode(opts.passphrase), kdfSalt, DEFAULT_PBKDF2_ITERATIONS);
  try {
    const { wrapped_vmk_b64, wrap_iv_b64 } = await wrapVMKWithKEK(
      opts.vmk,
      kek,
      opts.vaultId,
      slotId,
      'yubikey_gate_passphrase'
    );
    const fp = toHex(sha256Sync(utf8Encode(opts.pending.credIdB64Url)).subarray(0, 8)).toUpperCase();
    const keySlot: KeySlot = {
      slot_id: slotId,
      slot_type: 'yubikey_gate_passphrase',
      label: opts.pending.label,
      key_fingerprint: fp,
      credential_id_b64: opts.pending.credIdB64Url,
      kdf: 'PBKDF2-SHA256',
      kdf_iterations: DEFAULT_PBKDF2_ITERATIONS,
      kdf_salt_b64: toBase64(kdfSalt),
      wrapped_vmk_b64,
      wrap_iv_b64,
    };
    const finished = await api.webAuthnRegisterFinish({
      challenge_id: opts.pending.challengeId,
      label: opts.pending.label,
      prf_supported: false,
      credential: opts.pending.credentialJSON,
      key_slot: keySlot,
    });
    return finished.key_slot;
  } finally {
    zeroize(kek);
  }
}

export type UnlockYubiKeyResult =
  | { status: 'unlocked'; vmk: Uint8Array<ArrayBuffer>; slot: KeySlotRecord }
  | { status: 'needs_passphrase'; slot: KeySlotRecord };

/**
 * Unlocks the Vault Master Key via a single YubiKey touch (WebAuthn assertion + CTAP2 PRF evalByCredential).
 */
export async function unlockVaultWithYubiKey(opts: {
  vaultId: string;
  vmkCheckB64?: string;
  vmkCheckIVB64?: string;
  onStatus?: (msg: string) => void;
}): Promise<UnlockYubiKeyResult> {
  opts.onStatus?.('Requesting WebAuthn hardware assertion challenge...');
  const begin = await api.webAuthnAssertBegin();
  const reqOpts = prepareRequestOptions(begin.publicKey, begin.prf_salts);

  opts.onStatus?.('Touch your enrolled YubiKey to unlock the vault...');
  const cred = (await navigator.credentials.get({ publicKey: reqOpts })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error('YubiKey unlock was cancelled.');
  }

  const prfRes = extractPRFResult(cred);
  const assertionJSON = serializeAssertionStrippingPRF(cred);

  opts.onStatus?.('Verifying FIDO2 signature & signCount...');
  const verified = await api.webAuthnAssertFinish({
    challenge_id: begin.challenge_id,
    assertion: assertionJSON,
  });
  const slot = verified.key_slot;

  if (slot.slot_type === 'yubikey_gate_passphrase') {
    zeroize(prfRes.first);
    return { status: 'needs_passphrase', slot };
  }

  if (!prfRes.first) {
    throw new Error(
      'YubiKey signature verified, but this browser did not return a CTAP2 PRF secret. Use a PRF-capable browser or unlock via your Printable Fallback Recovery Key.'
    );
  }

  const kek = await hkdfSha256(prfRes.first, fromBase64(slot.kdf_salt_b64), 'evlt-v1-yubikey-prf-kek', 32);
  try {
    const vmk = await unwrapVMKWithKEK(slot, kek, opts.vaultId);
    if (opts.vmkCheckB64 && opts.vmkCheckIVB64) {
      const ok = await verifyVMKCheck(vmk, opts.vaultId, opts.vmkCheckB64, opts.vmkCheckIVB64);
      if (!ok) {
        zeroize(vmk);
        throw new Error('Unwrapped VMK failed integrity sentinel check.');
      }
    }
    return { status: 'unlocked', vmk, slot };
  } finally {
    zeroize(prfRes.first);
    zeroize(kek);
  }
}

export async function finishHardwareGatedUnlock(opts: {
  slot: KeySlotRecord;
  passphrase: string;
  vaultId: string;
  vmkCheckB64?: string;
  vmkCheckIVB64?: string;
}): Promise<Uint8Array<ArrayBuffer>> {
  const kek = await derivePBKDF2Key(
    utf8Encode(opts.passphrase),
    fromBase64(opts.slot.kdf_salt_b64),
    opts.slot.kdf_iterations || DEFAULT_PBKDF2_ITERATIONS
  );
  try {
    const vmk = await unwrapVMKWithKEK(opts.slot, kek, opts.vaultId);
    if (opts.vmkCheckB64 && opts.vmkCheckIVB64) {
      const ok = await verifyVMKCheck(vmk, opts.vaultId, opts.vmkCheckB64, opts.vmkCheckIVB64);
      if (!ok) {
        zeroize(vmk);
        throw new Error('Incorrect passphrase for this hardware-gated YubiKey slot.');
      }
    }
    return vmk;
  } finally {
    zeroize(kek);
  }
}

/**
 * Unlocks a standalone downloaded .evlt file directly using any embedded yubikey_prf slot
 * (works offline / without server DB lookup as long as RP ID matches!).
 */
export async function unlockLocalArchiveWithYubiKey(
  header: EvltHeader
): Promise<{ vmk: Uint8Array<ArrayBuffer>; slot: KeySlot }> {
  const prfSlots = header.key_slots.filter(
    (s) => s.slot_type === 'yubikey_prf' && s.credential_id_b64 && s.prf_salt_b64
  );
  if (prfSlots.length === 0) {
    throw new Error('This archive does not contain any YubiKey PRF slots. Unlock it with your Printable Recovery Key.');
  }

  const evalByCredential: Record<string, { first: Uint8Array<ArrayBuffer> }> = {};
  const allowCredentials: PublicKeyCredentialDescriptor[] = [];
  for (const s of prfSlots) {
    evalByCredential[s.credential_id_b64!] = { first: fromBase64(s.prf_salt_b64!) };
    allowCredentials.push({
      type: 'public-key',
      id: fromBase64Url(s.credential_id_b64!),
    });
  }

  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: randomBytes(32),
      rpId: window.location.hostname,
      allowCredentials,
      userVerification: 'preferred',
      extensions: { prf: { evalByCredential } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error('YubiKey prompt was cancelled.');
  }

  const credIdB64 = toBase64Url(new Uint8Array(cred.rawId));
  const slot = prfSlots.find((s) => s.credential_id_b64 === credIdB64);
  if (!slot) {
    throw new Error('The tapped YubiKey does not match any key slot embedded in this archive.');
  }

  const prfRes = extractPRFResult(cred);
  if (!prfRes.first) {
    throw new Error('Browser did not return CTAP2 PRF output for this YubiKey.');
  }

  const kek = await hkdfSha256(prfRes.first, fromBase64(slot.kdf_salt_b64), 'evlt-v1-yubikey-prf-kek', 32);
  try {
    const vmk = await unwrapVMKWithKEK(slot, kek, header.vault_id);
    return { vmk, slot };
  } finally {
    zeroize(prfRes.first);
    zeroize(kek);
  }
}

export async function loginWithYubiKey(opts: { username?: string; mfaToken?: string }) {
  const begin = await api.webAuthnLoginBegin({
    username: opts.username,
    mfa_token: opts.mfaToken,
  });
  const reqOpts = prepareRequestOptions(begin.publicKey);
  const cred = (await navigator.credentials.get({ publicKey: reqOpts })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error('YubiKey authentication was cancelled.');
  }
  return api.webAuthnLoginFinish({
    challenge_id: begin.challenge_id,
    mfa_token: opts.mfaToken,
    assertion: serializeAssertionStrippingPRF(cred),
  });
}
