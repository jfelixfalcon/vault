import { asBuf, fromBase64, toBase64, utf8Encode, zeroize } from './encoding';

export interface EphemeralDesktopECDH {
  privateKey: CryptoKey;
  publicSpkiB64: string;
}

/**
 * Generates an ephemeral non-extractable ECDH P-256 keypair inside Web Crypto
 * for one-time zero-knowledge VMK handoff from an enrolled Android phone.
 */
export async function generateDesktopEphemeralECDH(): Promise<EphemeralDesktopECDH> {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
  const spki = await crypto.subtle.exportKey('spki', pair.publicKey);
  return {
    privateKey: pair.privateKey,
    publicSpkiB64: toBase64(new Uint8Array(spki)),
  };
}

/**
 * Decrypts a 32-byte VMK sealed by the Android device using ephemeral ECDH P-256
 * + HKDF-SHA256 ("evlt-v1-phone-unlock-v1") + AES-256-GCM.
 */
export async function decryptRemoteUnlockedVMK(params: {
  desktopPrivateKey: CryptoKey;
  phonePubSpkiB64: string;
  challengeB64: string;
  requestId: string;
  slotId: string;
  encryptedVmkB64: string;
  ivB64: string;
}): Promise<Uint8Array<ArrayBuffer>> {
  const phonePubBytes = fromBase64(params.phonePubSpkiB64);
  const phonePubKey = await crypto.subtle.importKey(
    'spki',
    phonePubBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: phonePubKey },
    params.desktopPrivateKey,
    256
  );
  const sharedBytes = new Uint8Array(sharedBits);
  let transportKey: CryptoKey;
  try {
    const hkdfBase = await crypto.subtle.importKey('raw', sharedBytes, 'HKDF', false, ['deriveKey']);
    transportKey = await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: utf8Encode(params.challengeB64),
        info: utf8Encode('evlt-v1-phone-unlock-v1'),
      },
      hkdfBase,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
  } finally {
    zeroize(sharedBytes);
  }

  const ciphertext = fromBase64(params.encryptedVmkB64);
  const iv = fromBase64(params.ivB64);
  const aad = utf8Encode(`evlt-v1-phone-unlock:${params.requestId}:${params.slotId}`);

  const plainBuf = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: aad,
      tagLength: 128,
    },
    transportKey,
    ciphertext
  );
  const vmk = asBuf(new Uint8Array(plainBuf));
  if (vmk.byteLength !== 32) {
    zeroize(vmk);
    throw new Error('Decrypted VMK has unexpected length');
  }
  return vmk;
}

export function detectClientLabel(): string {
  if (typeof navigator === 'undefined') return 'Desktop Browser';
  const ua = navigator.userAgent;
  let browser = 'Browser';
  if (ua.includes('Edg/')) browser = 'Edge';
  else if (ua.includes('Chrome/') && !ua.includes('Chromium/')) browser = 'Chrome';
  else if (ua.includes('Firefox/')) browser = 'Firefox';
  else if (ua.includes('Safari/') && !ua.includes('Chrome/')) browser = 'Safari';

  let os = 'Desktop';
  if (ua.includes('Windows')) os = 'Windows';
  else if (ua.includes('Mac OS X')) os = 'macOS';
  else if (ua.includes('Linux')) os = 'Linux';
  else if (ua.includes('CrOS')) os = 'ChromeOS';

  return `${browser} on ${os}`;
}
