import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import path from 'node:path';

export const SIG_MAGIC = Buffer.from('MSIG', 'ascii');
export const SIG_VERSION = 1;
export const SIG_ENVELOPE_SIZE = 104; // 4 magic + 2 ver + 2 flags + 32 pubkey sha256 + 64 ed25519 sig

const SIG_DOMAIN = Buffer.from('mirage-sig-v1:', 'ascii');

function loadPrivateKey(keyOrPath) {
  if (keyOrPath instanceof crypto.KeyObject) return keyOrPath;
  const text = Buffer.isBuffer(keyOrPath) ? keyOrPath.toString('utf8') : String(keyOrPath);
  if (text.includes('BEGIN PRIVATE KEY')) {
    return crypto.createPrivateKey(text);
  }
  throw new Error('Expected Ed25519 PEM private key');
}

function loadPublicKey(keyOrPath) {
  if (keyOrPath instanceof crypto.KeyObject) return keyOrPath;
  const text = Buffer.isBuffer(keyOrPath) ? keyOrPath.toString('utf8') : String(keyOrPath);
  if (text.includes('BEGIN PUBLIC KEY')) {
    return crypto.createPublicKey(text);
  }
  throw new Error('Expected Ed25519 PEM public key');
}

export async function readPrivateKey(input) {
  if (!input) return null;
  if (input instanceof crypto.KeyObject) return input;
  const str = String(input);
  if (str.includes('BEGIN PRIVATE KEY')) return crypto.createPrivateKey(str);
  const pem = await fsp.readFile(path.resolve(str), 'utf8');
  return crypto.createPrivateKey(pem);
}

export async function readPublicKey(input) {
  if (!input) return null;
  if (input instanceof crypto.KeyObject) return input;
  const str = String(input);
  if (str.includes('BEGIN PUBLIC KEY')) return crypto.createPublicKey(str);
  const pem = await fsp.readFile(path.resolve(str), 'utf8');
  return crypto.createPublicKey(pem);
}

export function publicKeyFingerprint(pubKeyObj) {
  const der = pubKeyObj.export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(der).digest();
}

/**
 * Generate an Ed25519 publisher signing keypair and optionally write `<prefix>.key` / `<prefix>.pub`.
 */
export async function generateSigningKeypair({ outputPrefix = null } = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
  const fingerprint = publicKeyFingerprint(publicKey).toString('hex');

  let privateKeyPath = null;
  let publicKeyPath = null;
  if (outputPrefix) {
    const resolved = path.resolve(outputPrefix);
    await fsp.mkdir(path.dirname(resolved), { recursive: true });
    privateKeyPath = `${resolved}.key`;
    publicKeyPath = `${resolved}.pub`;
    await fsp.writeFile(privateKeyPath, privateKeyPem, { mode: 0o600 });
    await fsp.writeFile(publicKeyPath, publicKeyPem, { mode: 0o644 });
  }

  return { privateKeyPem, publicKeyPem, privateKeyPath, publicKeyPath, fingerprint };
}

/**
 * Create a 104-byte MSIG Ed25519 signature envelope over a 32-byte payload SHA-256 digest.
 */
export function buildSignatureEnvelope(payloadSha256, privateKeyInput) {
  const privKey = loadPrivateKey(privateKeyInput);
  const pubKey = crypto.createPublicKey(privKey);
  const fp = publicKeyFingerprint(pubKey);
  const msg = Buffer.concat([SIG_DOMAIN, payloadSha256]);
  const sig = crypto.sign(null, msg, privKey);
  if (sig.length !== 64) {
    throw new Error(`Expected 64-byte Ed25519 signature, got ${sig.length}`);
  }

  const env = Buffer.alloc(SIG_ENVELOPE_SIZE);
  SIG_MAGIC.copy(env, 0);
  env.writeUInt16BE(SIG_VERSION, 4);
  env.writeUInt16BE(0, 6);
  fp.copy(env, 8);
  sig.copy(env, 40);
  return env;
}

/**
 * Verify a 104-byte MSIG envelope against `payloadSha256` and `publicKeyInput`.
 * Returns `{ valid: true, fingerprint }` or throws an Error with a clear reason.
 */
export function verifySignatureEnvelope(envelope104, payloadSha256, publicKeyInput) {
  if (!Buffer.isBuffer(envelope104) || envelope104.length !== SIG_ENVELOPE_SIZE) {
    throw new Error('Signature verification failed: missing or malformed MSIG envelope');
  }
  if (!envelope104.subarray(0, 4).equals(SIG_MAGIC)) {
    throw new Error('Signature verification failed: volume/patch is unsigned');
  }
  const version = envelope104.readUInt16BE(4);
  if (version !== SIG_VERSION) {
    throw new Error(`Signature verification failed: unsupported MSIG version ${version}`);
  }
  const pubKey = loadPublicKey(publicKeyInput);
  const expectedFp = publicKeyFingerprint(pubKey);
  const actualFp = envelope104.subarray(8, 40);
  if (!crypto.timingSafeEqual(expectedFp, actualFp)) {
    throw new Error('Signature verification failed: signed by a different publisher key');
  }
  const sig = envelope104.subarray(40, 104);
  const msg = Buffer.concat([SIG_DOMAIN, payloadSha256]);
  const ok = crypto.verify(null, msg, pubKey, sig);
  if (!ok) {
    throw new Error('Signature verification failed: invalid Ed25519 signature (payload modified)');
  }
  return { valid: true, fingerprint: expectedFp.toString('hex') };
}

/**
 * Compute SHA-256 of an ISO byte stream with bytes [0..104) zeroed (the MSIG slot inside ISO System Area).
 */
export async function hashIsoStreamForSigning(byteIterable) {
  const hash = crypto.createHash('sha256');
  let offset = 0;
  for await (const raw of byteIterable) {
    const chunk = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    if (offset < SIG_ENVELOPE_SIZE) {
      const zeroCount = Math.min(chunk.length, SIG_ENVELOPE_SIZE - offset);
      hash.update(Buffer.alloc(zeroCount, 0));
      if (chunk.length > zeroCount) {
        hash.update(chunk.subarray(zeroCount));
      }
    } else {
      hash.update(chunk);
    }
    offset += chunk.length;
  }
  return hash.digest();
}

/**
 * Wrap an ISO byte stream generator to inject the 104-byte MSIG envelope at ISO offset 0..104
 * (inside the ISO 9660 System Area, ignored by all OS ISO drivers).
 */
export async function* injectIsoSignature(byteIterable, envelope104) {
  let offset = 0;
  for await (const raw of byteIterable) {
    const chunk = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    if (offset < SIG_ENVELOPE_SIZE) {
      const copy = Buffer.from(chunk);
      const envOff = offset;
      const take = Math.min(copy.length, SIG_ENVELOPE_SIZE - envOff);
      envelope104.copy(copy, 0, envOff, envOff + take);
      yield copy;
    } else {
      yield chunk;
    }
    offset += chunk.length;
  }
}

/**
 * Verify the Ed25519 MSIG envelope embedded in ISO System Area [0..104) of a random-access byte source.
 */
export async function verifyIsoByteSourceSignature(isoByteSource, publicKeyInput) {
  if (isoByteSource.totalSize < SIG_ENVELOPE_SIZE) {
    throw new Error('Signature verification failed: ISO image too small');
  }
  const env = await isoByteSource.readRange(0, SIG_ENVELOPE_SIZE);
  const hash = crypto.createHash('sha256');
  const chunkSize = 256 * 1024;
  for (let off = 0; off < isoByteSource.totalSize; off += chunkSize) {
    const len = Math.min(chunkSize, isoByteSource.totalSize - off);
    const data = await isoByteSource.readRange(off, len);
    if (off === 0) {
      const zeroCount = Math.min(data.length, SIG_ENVELOPE_SIZE);
      hash.update(Buffer.alloc(zeroCount, 0));
      if (data.length > zeroCount) hash.update(data.subarray(zeroCount));
    } else {
      hash.update(data);
    }
  }
  return verifySignatureEnvelope(env, hash.digest(), publicKeyInput);
}
