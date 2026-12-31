import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { deriveMasterKey } from './crypto.mjs';
import { readPrivateKey, readPublicKey } from './sign.mjs';

export const TOKEN_PREFIX = 'mirage1:';
export const KEYRING_MAGIC = Buffer.from('MKR1', 'ascii');
export const KEYRING_VERSION = 1;

// ASN.1 SPKI prefix for raw 32-byte Ed25519 public key (RFC 8410)
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function spkiPubKeyToRaw32(pubKeyObj) {
  const der = pubKeyObj.export({ type: 'spki', format: 'der' });
  if (der.length !== 44 || !der.subarray(0, 12).equals(ED25519_SPKI_PREFIX)) {
    throw new Error('Expected Ed25519 public key');
  }
  return Buffer.from(der.subarray(12));
}

export function raw32ToEd25519PublicKey(raw32) {
  if (!Buffer.isBuffer(raw32) || raw32.length !== 32) {
    throw new Error('Invalid raw Ed25519 public key length (expected 32 bytes)');
  }
  const der = Buffer.concat([ED25519_SPKI_PREFIX, raw32]);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

export function isKeyToken(value) {
  return typeof value === 'string' && value.trim().startsWith(TOKEN_PREFIX);
}

/**
 * Generate a compact, copy-pasteable `mirage1:...` key token bundling:
 *  - passphrase (auto-generated 256-bit base64url secret if omitted and no keyfile provided)
 *  - optional binary keyfile bytes
 *  - optional pinned Ed25519 publisher public key (derived from `signPrivateKey` or `publicKey`)
 *  - optional human label hint (never stored in the shards)
 */
export async function generateKeyToken({
  passphrase = null,
  keyfile = null,
  signPrivateKey = null,
  publicKey = null,
  label = '',
} = {}) {
  let keyfileBytes = null;
  if (keyfile != null) {
    keyfileBytes = Buffer.isBuffer(keyfile) ? keyfile : await fsp.readFile(path.resolve(keyfile));
  }

  let effectivePass = passphrase;
  if (effectivePass == null && !keyfileBytes) {
    effectivePass = crypto.randomBytes(32).toString('base64url');
  }

  let pubRaw32 = null;
  if (signPrivateKey) {
    const priv = await readPrivateKey(signPrivateKey);
    pubRaw32 = spkiPubKeyToRaw32(crypto.createPublicKey(priv));
  } else if (publicKey) {
    const pub = await readPublicKey(publicKey);
    pubRaw32 = spkiPubKeyToRaw32(pub);
  }

  const payload = { v: 1 };
  if (effectivePass != null && effectivePass !== '') payload.p = effectivePass;
  if (keyfileBytes && keyfileBytes.length > 0) payload.kf = keyfileBytes.toString('base64url');
  if (pubRaw32) payload.pub = pubRaw32.toString('base64url');
  if (label) payload.l = String(label).slice(0, 64);

  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  return `${TOKEN_PREFIX}${encoded}`;
}

/**
 * Parse a `mirage1:...` token into `{ passphrase, keyfileBytes, verifyPublicKey, pubFingerprint, label, rawToken }`.
 */
export function parseKeyToken(tokenStr) {
  const trimmed = String(tokenStr || '').trim();
  if (!trimmed.startsWith(TOKEN_PREFIX)) {
    throw new Error('Not a valid mirage1: key token');
  }
  const b64 = trimmed.slice(TOKEN_PREFIX.length);
  let obj;
  try {
    obj = JSON.parse(Buffer.from(b64, 'base64url').toString('utf8'));
  } catch {
    throw new Error('Malformed mirage1: key token payload');
  }
  if (!obj || obj.v !== 1) {
    throw new Error(`Unsupported mirage1 token version: ${obj?.v}`);
  }
  const passphrase = typeof obj.p === 'string' ? obj.p : '';
  const keyfileBytes = typeof obj.kf === 'string' && obj.kf.length > 0 ? Buffer.from(obj.kf, 'base64url') : null;
  let verifyPublicKey = null;
  let pubFingerprint = null;
  if (typeof obj.pub === 'string' && obj.pub.length > 0) {
    const raw32 = Buffer.from(obj.pub, 'base64url');
    verifyPublicKey = raw32ToEd25519PublicKey(raw32);
    const der = verifyPublicKey.export({ type: 'spki', format: 'der' });
    pubFingerprint = crypto.createHash('sha256').update(der).digest('hex');
  }
  return {
    passphrase,
    keyfileBytes,
    verifyPublicKey,
    pubFingerprint,
    label: typeof obj.l === 'string' ? obj.l : '',
    rawToken: trimmed,
  };
}

/**
 * Normalize any user key input (plain passphrase string, `mirage1:...` token string, or
 * `{ passphrase, keyfile?, verifyPublicKey? }` object) into a uniform credential record.
 */
export async function normalizeKeyInput(rawKey) {
  if (typeof rawKey === 'string') {
    if (isKeyToken(rawKey)) {
      const parsed = parseKeyToken(rawKey);
      return {
        passphrase: parsed.passphrase,
        keyfileBytes: parsed.keyfileBytes,
        verifyPublicKey: parsed.verifyPublicKey,
        label: parsed.label,
      };
    }
    return { passphrase: rawKey, keyfileBytes: null, verifyPublicKey: null, label: '' };
  }

  if (rawKey && typeof rawKey === 'object') {
    if (typeof rawKey.token === 'string' && isKeyToken(rawKey.token)) {
      const parsed = parseKeyToken(rawKey.token);
      return {
        passphrase: parsed.passphrase,
        keyfileBytes: parsed.keyfileBytes,
        verifyPublicKey: parsed.verifyPublicKey,
        label: rawKey.label || parsed.label,
      };
    }
    if (typeof rawKey.passphrase === 'string' && isKeyToken(rawKey.passphrase) && !rawKey.keyfile) {
      const parsed = parseKeyToken(rawKey.passphrase);
      return {
        passphrase: parsed.passphrase,
        keyfileBytes: parsed.keyfileBytes,
        verifyPublicKey: parsed.verifyPublicKey,
        label: rawKey.label || parsed.label,
      };
    }
    const keyfileBytes =
      rawKey.keyfileBytes != null
        ? Buffer.isBuffer(rawKey.keyfileBytes)
          ? rawKey.keyfileBytes
          : Buffer.from(rawKey.keyfileBytes)
        : rawKey.keyfile != null
          ? Buffer.isBuffer(rawKey.keyfile)
            ? rawKey.keyfile
            : await fsp.readFile(path.resolve(rawKey.keyfile))
          : null;
    const verifyPublicKey = rawKey.verifyPublicKey ? await readPublicKey(rawKey.verifyPublicKey) : null;
    return {
      passphrase: rawKey.passphrase ?? rawKey.key ?? '',
      keyfileBytes,
      verifyPublicKey,
      label: rawKey.label ?? '',
    };
  }

  throw new Error('Invalid key entry');
}

// ---------------------------------------------------------------------------
// Encrypted Local Keyring (`MKR1`: scrypt + AES-256-GCM)
// ---------------------------------------------------------------------------

/**
 * Detect whether a buffer/file is an encrypted MKR1 keyring.
 */
export async function isEncryptedKeyringFile(filePath) {
  const fh = await fsp.open(path.resolve(filePath), 'r');
  try {
    const hdr = Buffer.alloc(6);
    const { bytesRead } = await fh.read(hdr, 0, 6, 0);
    return bytesRead >= 6 && hdr.subarray(0, 4).equals(KEYRING_MAGIC);
  } finally {
    await fh.close();
  }
}

export function encryptKeyringBuffer(entries, masterPassphrase) {
  const salt = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const key = deriveMasterKey(masterPassphrase, salt);

  const header = Buffer.alloc(4 + 2 + 32 + 12);
  KEYRING_MAGIC.copy(header, 0);
  header.writeUInt16BE(KEYRING_VERSION, 4);
  salt.copy(header, 6);
  nonce.copy(header, 38);

  const plaintext = Buffer.from(
    JSON.stringify({ version: 1, updatedAt: new Date().toISOString(), entries }),
    'utf8',
  );
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(header);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([header, ct, tag]);
}

export function decryptKeyringBuffer(buf, masterPassphrase) {
  if (buf.length < 4 + 2 + 32 + 12 + 16 || !buf.subarray(0, 4).equals(KEYRING_MAGIC)) {
    throw new Error('Not a valid encrypted MKR1 keyring file');
  }
  const version = buf.readUInt16BE(4);
  if (version !== KEYRING_VERSION) {
    throw new Error(`Unsupported keyring version: ${version}`);
  }
  const header = buf.subarray(0, 50);
  const salt = buf.subarray(6, 38);
  const nonce = buf.subarray(38, 50);
  const ct = buf.subarray(50, buf.length - 16);
  const tag = buf.subarray(buf.length - 16);

  const key = deriveMasterKey(masterPassphrase, salt);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(header);
  decipher.setAuthTag(tag);
  let pt;
  try {
    pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    throw new Error('Failed to unlock encrypted keyring (wrong master passphrase or corrupted file)');
  }
  const parsed = JSON.parse(pt.toString('utf8'));
  if (!Array.isArray(parsed.entries)) {
    throw new Error('Malformed encrypted keyring payload');
  }
  return parsed;
}

export async function saveEncryptedKeyring(filePath, entries, masterPassphrase) {
  const resolved = path.resolve(filePath);
  await fsp.mkdir(path.dirname(resolved), { recursive: true });
  const buf = encryptKeyringBuffer(entries, masterPassphrase);
  await fsp.writeFile(resolved, buf, { mode: 0o600 });
  return { filePath: resolved, count: entries.length, size: buf.length };
}

export async function loadEncryptedKeyring(filePath, masterPassphrase) {
  const buf = await fsp.readFile(path.resolve(filePath));
  return decryptKeyringBuffer(buf, masterPassphrase);
}

export async function initEncryptedKeyring(filePath, masterPassphrase) {
  return saveEncryptedKeyring(filePath, [], masterPassphrase);
}

export async function addToEncryptedKeyring(
  filePath,
  masterPassphrase,
  { tokenOrPassphrase, keyfile = null, publicKey = null, label = '' },
) {
  let entries = [];
  try {
    const existing = await loadEncryptedKeyring(filePath, masterPassphrase);
    entries = existing.entries;
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }

  let token;
  if (isKeyToken(tokenOrPassphrase)) {
    const parsed = parseKeyToken(tokenOrPassphrase);
    if (label && !parsed.label) {
      token = await generateKeyToken({
        passphrase: parsed.passphrase,
        keyfile: parsed.keyfileBytes,
        publicKey: parsed.verifyPublicKey,
        label,
      });
    } else {
      token = tokenOrPassphrase.trim();
    }
  } else {
    token = await generateKeyToken({
      passphrase: tokenOrPassphrase,
      keyfile,
      publicKey,
      label,
    });
  }

  const parsedNew = parseKeyToken(token);
  const entry = {
    label: label || parsedNew.label || `key-${entries.length + 1}`,
    token,
    addedAt: new Date().toISOString(),
  };

  // Deduplicate exact identical token
  if (!entries.some((e) => e.token === token)) {
    entries.push(entry);
  }
  await saveEncryptedKeyring(filePath, entries, masterPassphrase);
  return { entry, count: entries.length };
}

export async function removeFromEncryptedKeyring(filePath, masterPassphrase, indexOrLabel) {
  const existing = await loadEncryptedKeyring(filePath, masterPassphrase);
  const entries = existing.entries;
  let removed = null;

  const asNum = Number(indexOrLabel);
  if (Number.isInteger(asNum) && asNum >= 1 && asNum <= entries.length) {
    [removed] = entries.splice(asNum - 1, 1);
  } else {
    const idx = entries.findIndex((e) => e.label === indexOrLabel);
    if (idx === -1) {
      throw new Error(`No keyring entry matching "${indexOrLabel}"`);
    }
    [removed] = entries.splice(idx, 1);
  }

  await saveEncryptedKeyring(filePath, entries, masterPassphrase);
  return { removed, count: entries.length };
}
