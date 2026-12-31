import crypto from 'node:crypto';

export const HEADER_SIZE = 65536; // 64 KiB total header region (aligned to default block size)
export const SALT_SIZE = 32;
export const SLOT_COUNT = 128;
export const SLOT_SIZE = 128; // 112 bytes plaintext + 16 bytes GCM tag
export const SLOT_PLAINTEXT_SIZE = 112;
export const TAG_SIZE = 16;
export const DEFAULT_BLOCK_SIZE = 65536; // 64 KiB
export const NO_BLOCK = 0xffffffff;

export const SLOT_MAGIC = Buffer.from('MRG1', 'ascii');
export const FORMAT_VERSION = 1;

export const BLOCK_TYPE_INDEX = 0x01;
export const BLOCK_TYPE_DATA = 0x02;

export const FLAG_GZIP = 0x0001;
export const FLAG_ISO9660 = 0x0002;
export const FLAG_BLOCK_PATCH = 0x0004;

// Memory-hard scrypt parameters (32 MiB RAM: ~50ms native, ~450ms pure-JS browser worker)
export const SCRYPT_N = 32768; // 2^15
export const SCRYPT_R = 8;
export const SCRYPT_P = 1;
export const SCRYPT_MAXMEM = 128 * 1024 * 1024;

/**
 * Combine passphrase and optional keyfile bytes into KDF input.
 * Without a keyfile, raw UTF-8 passphrase bytes are passed directly to scrypt.
 * With a keyfile, SHA-256(uint32be(passLen) || passBytes || keyfileBytes) binds both.
 */
export function buildSecretInput(passphrase, keyfileBytes = null) {
  const passBuf = Buffer.from(passphrase ?? '', 'utf8');
  if (!keyfileBytes || keyfileBytes.length === 0) {
    return passBuf;
  }
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(passBuf.length, 0);
  return crypto
    .createHash('sha256')
    .update(lenBuf)
    .update(passBuf)
    .update(keyfileBytes)
    .digest();
}

/**
 * Derive 32-byte master key from passphrase (+ optional keyfile) and container salt.
 */
export function deriveMasterKey(passphrase, containerSalt, keyfileBytes = null) {
  if (!Buffer.isBuffer(containerSalt) || containerSalt.length !== SALT_SIZE) {
    throw new Error(`Invalid container salt length: expected ${SALT_SIZE}`);
  }
  const secret = buildSecretInput(passphrase, keyfileBytes);
  return crypto.scryptSync(secret, containerSalt, 32, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  });
}

function hkdfKeyAndNonce(ikm, salt, info) {
  const okm = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 44));
  return {
    key: okm.subarray(0, 32),
    nonce: okm.subarray(32, 44),
  };
}

function slotInfo(slotIndex) {
  const prefix = Buffer.from('mirage-slot-v1:', 'ascii');
  const buf = Buffer.alloc(prefix.length + 4);
  prefix.copy(buf, 0);
  buf.writeUInt32BE(slotIndex >>> 0, prefix.length);
  return buf;
}

function blockInfo(blockType, logicalIndex, physicalId) {
  const prefix = Buffer.from('mirage-blk-v1:', 'ascii');
  const buf = Buffer.alloc(prefix.length + 1 + 4 + 4);
  prefix.copy(buf, 0);
  buf.writeUInt8(blockType & 0xff, prefix.length);
  buf.writeUInt32BE(logicalIndex >>> 0, prefix.length + 1);
  buf.writeUInt32BE(physicalId >>> 0, prefix.length + 5);
  return buf;
}

/**
 * Serialize a 112-byte volume descriptor plaintext.
 */
export function encodeVolumeDescriptor(desc) {
  const buf = Buffer.alloc(SLOT_PLAINTEXT_SIZE);
  SLOT_MAGIC.copy(buf, 0);
  buf.writeUInt16BE(FORMAT_VERSION, 4);
  buf.writeUInt16BE(desc.flags & 0xffff, 6);
  buf.writeUInt32BE(desc.blockSize >>> 0, 8);

  if (!Buffer.isBuffer(desc.volumeKey) || desc.volumeKey.length !== 32) {
    throw new Error('volumeKey must be 32 bytes');
  }
  desc.volumeKey.copy(buf, 12);
  buf.writeUInt32BE(desc.indexBlockId >>> 0, 44);
  buf.writeBigUInt64BE(BigInt(desc.streamLen), 48);
  buf.writeUInt32BE(desc.dataBlockCount >>> 0, 56);

  const labelBuf = Buffer.from(desc.label ?? '', 'utf8').subarray(0, 47);
  buf.writeUInt8(labelBuf.length, 60);
  labelBuf.copy(buf, 61);
  if (labelBuf.length < 47) {
    crypto.randomFillSync(buf, 61 + labelBuf.length, 47 - labelBuf.length);
  }
  buf.writeUInt32BE(0, 108);
  return buf;
}

/**
 * Parse a decrypted 112-byte volume descriptor plaintext.
 */
export function decodeVolumeDescriptor(buf) {
  if (buf.length !== SLOT_PLAINTEXT_SIZE) {
    return null;
  }
  if (!buf.subarray(0, 4).equals(SLOT_MAGIC)) {
    return null;
  }
  const version = buf.readUInt16BE(4);
  if (version !== FORMAT_VERSION) {
    throw new Error(`Unsupported Mirage volume version: ${version}`);
  }
  const flags = buf.readUInt16BE(6);
  const blockSize = buf.readUInt32BE(8);
  const volumeKey = Buffer.from(buf.subarray(12, 44));
  const indexBlockId = buf.readUInt32BE(44);
  const streamLen = Number(buf.readBigUInt64BE(48));
  const dataBlockCount = buf.readUInt32BE(56);
  const labelLen = buf.readUInt8(60);
  if (labelLen > 47) {
    return null;
  }
  const label = buf.subarray(61, 61 + labelLen).toString('utf8');
  return {
    version,
    flags,
    blockSize,
    volumeKey,
    indexBlockId,
    streamLen,
    dataBlockCount,
    label,
  };
}

/**
 * Encrypt a 112-byte volume descriptor into a 128-byte slot ciphertext+tag.
 */
export function encryptSlot(masterKey, containerSalt, slotIndex, plaintext112) {
  if (plaintext112.length !== SLOT_PLAINTEXT_SIZE) {
    throw new Error(`Slot plaintext must be ${SLOT_PLAINTEXT_SIZE} bytes`);
  }
  const info = slotInfo(slotIndex);
  const { key, nonce } = hkdfKeyAndNonce(masterKey, containerSalt, info);
  const aad = Buffer.concat([containerSalt, info]);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext112), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ct, tag]);
}

/**
 * Attempt to decrypt a 128-byte slot. Returns plaintext Buffer on success or null on auth failure.
 */
export function decryptSlot(masterKey, containerSalt, slotIndex, slotBytes128) {
  if (slotBytes128.length !== SLOT_SIZE) {
    return null;
  }
  const info = slotInfo(slotIndex);
  const { key, nonce } = hkdfKeyAndNonce(masterKey, containerSalt, info);
  const aad = Buffer.concat([containerSalt, info]);
  const ct = slotBytes128.subarray(0, SLOT_PLAINTEXT_SIZE);
  const tag = slotBytes128.subarray(SLOT_PLAINTEXT_SIZE, SLOT_SIZE);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    return null;
  }
}

/**
 * Encrypt a full block (plaintext length = blockSize - 16) into blockSize bytes (ct || tag).
 */
export function encryptBlock(volumeKey, containerSalt, blockType, logicalIndex, physicalId, plaintext) {
  const info = blockInfo(blockType, logicalIndex, physicalId);
  const { key, nonce } = hkdfKeyAndNonce(volumeKey, containerSalt, info);
  const aad = Buffer.concat([containerSalt, info]);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ct, tag]);
}

/**
 * Decrypt a full block (length = blockSize) into plaintext (length = blockSize - 16).
 * Throws on authentication failure.
 */
export function decryptBlock(volumeKey, containerSalt, blockType, logicalIndex, physicalId, blockBytes) {
  const info = blockInfo(blockType, logicalIndex, physicalId);
  const { key, nonce } = hkdfKeyAndNonce(volumeKey, containerSalt, info);
  const aad = Buffer.concat([containerSalt, info]);
  const payloadLen = blockBytes.length - TAG_SIZE;
  const ct = blockBytes.subarray(0, payloadLen);
  const tag = blockBytes.subarray(payloadLen);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

/**
 * Cryptographically secure unbiased Fisher-Yates shuffle in-place.
 */
export function secureShuffle(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}
