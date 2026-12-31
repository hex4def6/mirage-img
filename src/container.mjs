import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import zlib from 'node:zlib';
import {
  BLOCK_TYPE_DATA,
  BLOCK_TYPE_INDEX,
  DEFAULT_BLOCK_SIZE,
  FLAG_BLOCK_PATCH,
  FLAG_GZIP,
  FLAG_ISO9660,
  HEADER_SIZE,
  NO_BLOCK,
  SALT_SIZE,
  SLOT_COUNT,
  SLOT_SIZE,
  TAG_SIZE,
  decodeVolumeDescriptor,
  decryptBlock,
  decryptSlot,
  deriveMasterKey,
  encodeVolumeDescriptor,
  encryptBlock,
  encryptSlot,
  secureShuffle,
} from './crypto.mjs';
import { collectInputFiles, packFilesToStream, parseArchiveStream, sanitizeArchivePath } from './archive.mjs';
import { IsoReader, MultiVolumeIsoView, planIsoImage, SECTOR_SIZE } from './iso.mjs';
import { normalizeKeyInput } from './keyring.mjs';
import {
  buildBlockPatch,
  computeDirectoryDiff,
  createPatchedByteSource,
  OverlayIsoView,
  parseBlockPatch,
  signBlockPatchBuffer,
  verifyBlockPatchBuffer,
} from './patch.mjs';
import { generateParityShards } from './parity.mjs';
import { ShardRandomWriter, ShardReader } from './shards.mjs';
import {
  buildSignatureEnvelope,
  hashIsoStreamForSigning,
  injectIsoSignature,
  readPrivateKey,
  readPublicKey,
  verifyIsoByteSourceSignature,
} from './sign.mjs';

const ISO_PVD_OFFSET = 16 * SECTOR_SIZE; // 32768
const ISO_CD001 = Buffer.from('CD001', 'ascii');

/**
 * Inspect a ShardReader to detect whether it begins with an unencrypted polyglot
 * ISO 9660 public region, and compute the 64 KiB-aligned offset where the hidden
 * Mirage encrypted container begins.
 *
 * Returns { hasPublicRegion, publicIsoSize, mirageBaseOffset }.
 */
export async function detectContainerLayout(shardReader) {
  if (shardReader.totalSize >= ISO_PVD_OFFSET + SECTOR_SIZE) {
    const pvd = await shardReader.readAt(ISO_PVD_OFFSET, SECTOR_SIZE);
    if (pvd[0] === 1 && pvd.subarray(1, 6).equals(ISO_CD001) && pvd[6] === 1) {
      const sectors = pvd.readUInt32LE(80);
      const publicIsoSize = sectors * SECTOR_SIZE;
      const mirageBaseOffset = Math.ceil(publicIsoSize / HEADER_SIZE) * HEADER_SIZE;
      if (sectors >= 19 && publicIsoSize <= shardReader.totalSize) {
        return {
          hasPublicRegion: true,
          publicIsoSize,
          mirageBaseOffset,
        };
      }
    }
  }
  return {
    hasPublicRegion: false,
    publicIsoSize: 0,
    mirageBaseOffset: 0,
  };
}

/**
 * Parse human-readable size strings such as "100M", "1G", "512K", "2MiB", or raw bytes.
 */
export function parseSize(input) {
  if (typeof input === 'number') return input;
  const match = String(input)
    .trim()
    .match(/^(\d+(?:\.\d+)?)\s*([kmgt]i?b?)?$/i);
  if (!match) {
    throw new Error(`Invalid size specification: "${input}"`);
  }
  const num = Number(match[1]);
  const unit = (match[2] || '').toLowerCase();
  const mult =
    unit === '' || unit === 'b'
      ? 1
      : unit.startsWith('k')
        ? 1024
        : unit.startsWith('m')
          ? 1024 ** 2
          : unit.startsWith('g')
            ? 1024 ** 3
            : unit.startsWith('t')
              ? 1024 ** 4
              : 1;
  return Math.floor(num * mult);
}

export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let val = bytes / 1024;
  let u = 0;
  while (val >= 1024 && u < units.length - 1) {
    val /= 1024;
    u++;
  }
  return `${val.toFixed(2)} ${units[u]}`;
}

function indexEntriesPerBlock(blockSize) {
  return Math.floor((blockSize - TAG_SIZE - 8) / 4);
}

function calculateVolumeBlockCounts(streamLen, blockSize) {
  const payloadCap = blockSize - TAG_SIZE;
  const dataBlocks = Math.ceil(streamLen / payloadCap);
  const perIndex = indexEntriesPerBlock(blockSize);
  const indexBlocks = dataBlocks === 0 ? 0 : Math.ceil(dataBlocks / perIndex);
  return { dataBlocks, indexBlocks, totalBlocks: dataBlocks + indexBlocks };
}

async function gzipAsyncIterable(iterable) {
  const chunks = [];
  let total = 0;
  const gz = zlib.createGzip({ level: 6 });
  const done = new Promise((resolve, reject) => {
    gz.on('data', (c) => {
      chunks.push(c);
      total += c.length;
    });
    gz.on('end', resolve);
    gz.on('error', reject);
  });
  for await (const chunk of iterable) {
    if (!gz.write(chunk)) {
      await new Promise((r) => gz.once('drain', r));
    }
  }
  gz.end();
  await done;
  return Buffer.concat(chunks, total);
}

/**
 * Create a plausibly deniable multi-volume Mirage container — either as a single `.img` file
 * OR directly as a directory of fixed-size `.img` shards (`shardSize != null`).
 *
 * Each volume defaults to a real mountable ISO 9660 + Joliet + Rock Ridge filesystem
 * stored uncompressed for instant O(1) random-access mounting (WebDAV / Linux NBD / export-iso).
 * Set `compress: true` for smaller gzipped streams (still extractable/exportable to ISO).
 * Set `rawIso: true` on a volume to pack an existing `.iso` file verbatim.
 */
export async function createContainer({
  outputPath,
  volumes = [],
  publicPath = null,
  publicFiles = null,
  publicLabel = 'PUBLIC',
  publicRawIso = false,
  signPrivateKey = null,
  parityCount = 0,
  totalSize = null,
  shardSize = null,
  blockSize = DEFAULT_BLOCK_SIZE,
  format = 'iso', // 'iso' (default, mountable everywhere) | 'mfs' (compact archive)
  compress = false, // default false for ISO so live random-access mounting works in O(1)
  paddingPercent = 25,
}) {
  const hasPublic = Boolean(publicPath || (Array.isArray(publicFiles) && publicFiles.length > 0));
  if ((!Array.isArray(volumes) || volumes.length === 0) && !hasPublic) {
    throw new Error('At least one encrypted volume or a public unencrypted region is required');
  }
  if (volumes.length > SLOT_COUNT) {
    throw new Error(`Maximum ${SLOT_COUNT} volumes per container`);
  }
  if (blockSize < 4096 || blockSize % 4096 !== 0) {
    throw new Error('blockSize must be a multiple of 4096 (>= 4096)');
  }

  const signingKeyObj = signPrivateKey ? await readPrivateKey(signPrivateKey) : null;

  // Prepare optional unencrypted public ISO 9660 region at offset 0 (polyglot .iso!)
  let publicPlan = null;
  let publicIsoSize = 0;
  let publicFileCount = 0;
  let mirageBaseOffset = 0;

  if (hasPublic) {
    if (publicRawIso) {
      const isoPath = path.resolve(publicPath);
      const st = await fsp.stat(isoPath);
      if (st.size < 19 * SECTOR_SIZE || st.size % SECTOR_SIZE !== 0) {
        throw new Error(`Invalid raw public ISO file: ${isoPath}`);
      }
      publicIsoSize = st.size;
      publicFileCount = -1;
      publicPlan = {
        totalBytes: st.size,
        streamBytes: () => fs.createReadStream(isoPath, { highWaterMark: 256 * 1024 }),
      };
    } else {
      const pubCollected = publicFiles
        ? publicFiles.map((f) =>
            f.data !== undefined
              ? {
                  relPath: sanitizeArchivePath(f.relPath),
                  data: Buffer.isBuffer(f.data) ? f.data : Buffer.from(f.data),
                  size: Buffer.isBuffer(f.data) ? f.data.length : Buffer.byteLength(f.data),
                  mtimeMs: f.mtimeMs ?? Date.now(),
                  mode: f.mode ?? 0o644,
                }
              : {
                  relPath: sanitizeArchivePath(f.relPath),
                  absPath: f.absPath,
                  size: f.size,
                  mtimeMs: f.mtimeMs ?? Date.now(),
                  mode: f.mode ?? 0o644,
                },
          )
        : collectInputFiles(publicPath);
      publicFileCount = pubCollected.length;
      publicPlan = planIsoImage(pubCollected, { label: publicLabel });
      publicIsoSize = publicPlan.totalBytes;
    }
    if (signingKeyObj) {
      const baseStreamFn = publicPlan.streamBytes;
      const digest = await hashIsoStreamForSigning(baseStreamFn());
      const env = buildSignatureEnvelope(digest, signingKeyObj);
      publicPlan = {
        totalBytes: publicIsoSize,
        streamBytes: () => injectIsoSignature(baseStreamFn(), env),
      };
    }
    // Align hidden Mirage container start to a 64 KiB boundary after the public ISO
    mirageBaseOffset = Math.ceil(publicIsoSize / HEADER_SIZE) * HEADER_SIZE;
  }

  const parsedShardSize = shardSize != null ? parseSize(shardSize) : null;
  const preparedVolumes = [];
  let totalRequiredSlots = 0;

  for (let i = 0; i < volumes.length; i++) {
    const v = volumes[i];
    // Support either a single (passphrase/keyfile) OR multiple keys unlocking the same volume
    // via `keys: [{ passphrase, keyfile }]` or `passphrases: ["k1", "k2"]`.
    // The SAME key may also be assigned to MULTIPLE volumes (many-to-many access matrix, e.g.
    // Key A -> {Vol 1, Vol 2}, Key B -> {Vol 2, Vol 3}) with zero data block duplication!
    let rawKeys;
    if (Array.isArray(v.keys) && v.keys.length > 0) {
      rawKeys = v.keys;
    } else if (Array.isArray(v.passphrases) && v.passphrases.length > 0) {
      rawKeys = v.passphrases.map((p) => ({ passphrase: p, keyfile: v.keyfile ?? null }));
    } else {
      if (typeof v.passphrase !== 'string' && !v.keyfile) {
        throw new Error(`Volume #${i + 1} requires a passphrase, keyfile, passphrases[], or keys[]`);
      }
      rawKeys = [{ passphrase: v.passphrase ?? '', keyfile: v.keyfile ?? null }];
    }

    const volCredFingerprints = new Set();
    const resolvedKeys = [];
    for (const k of rawKeys) {
      const norm = await normalizeKeyInput(k);
      const fp = crypto
        .createHash('sha256')
        .update(Buffer.from(norm.passphrase, 'utf8'))
        .update(Buffer.from([0]))
        .update(norm.keyfileBytes ?? Buffer.alloc(0))
        .digest('hex');
      if (volCredFingerprints.has(fp)) {
        throw new Error(`Duplicate key specified twice for the same volume (#${i + 1})`);
      }
      volCredFingerprints.add(fp);
      resolvedKeys.push({ passphrase: norm.passphrase, keyfileBytes: norm.keyfileBytes });
    }
    totalRequiredSlots += resolvedKeys.length;
    if (totalRequiredSlots > SLOT_COUNT) {
      throw new Error(`Maximum ${SLOT_COUNT} total key slots per container (requested ${totalRequiredSlots})`);
    }

    const volFormat = v.rawIso ? 'iso' : (v.format ?? format);
    const volCompress = v.compress !== undefined ? v.compress : compress;
    const label = v.label ?? `VOL_${i + 1}`;

    let streamLen;
    let fileCount = 0;
    let makeStream;
    let flags = 0;

    if (v.blockPatchBuffer) {
      flags |= FLAG_BLOCK_PATCH;
      const patchBuf = signingKeyObj
        ? signBlockPatchBuffer(v.blockPatchBuffer, signingKeyObj)
        : v.blockPatchBuffer;
      const useGzip = v.compress !== undefined ? v.compress : true;
      if (useGzip) {
        flags |= FLAG_GZIP;
        const gzBuf = await gzipAsyncIterable((async function* () { yield patchBuf; })());
        streamLen = gzBuf.length;
        makeStream = async function* () {
          yield gzBuf;
        };
      } else {
        streamLen = patchBuf.length;
        makeStream = async function* () {
          yield patchBuf;
        };
      }
      fileCount = -2; // block binary diff patch
    } else if (v.rawIso) {
      flags |= FLAG_ISO9660;
      const isoPath = path.resolve(v.inputPath);
      const st = await fsp.stat(isoPath);
      let rawMaker = () => fs.createReadStream(isoPath, { highWaterMark: 256 * 1024 });
      if (signingKeyObj) {
        const digest = await hashIsoStreamForSigning(rawMaker());
        const env = buildSignatureEnvelope(digest, signingKeyObj);
        const origMaker = rawMaker;
        rawMaker = () => injectIsoSignature(origMaker(), env);
      }
      if (volCompress) {
        flags |= FLAG_GZIP;
        const gzBuf = await gzipAsyncIterable(rawMaker());
        streamLen = gzBuf.length;
        makeStream = async function* () {
          yield gzBuf;
        };
      } else {
        streamLen = st.size;
        makeStream = rawMaker;
      }
      fileCount = -1; // raw ISO
    } else {
      const files = v.files
        ? v.files.map((f) =>
            f.data !== undefined
              ? {
                  relPath: sanitizeArchivePath(f.relPath),
                  data: Buffer.isBuffer(f.data) ? f.data : Buffer.from(f.data),
                  size: Buffer.isBuffer(f.data) ? f.data.length : Buffer.byteLength(f.data),
                  mtimeMs: f.mtimeMs ?? Date.now(),
                  mode: f.mode ?? 0o644,
                }
              : {
                  relPath: sanitizeArchivePath(f.relPath),
                  absPath: f.absPath,
                  size: f.size,
                  mtimeMs: f.mtimeMs ?? Date.now(),
                  mode: f.mode ?? 0o644,
                },
          )
        : collectInputFiles(v.inputPath);
      fileCount = files.length;

      if (volFormat === 'iso') {
        flags |= FLAG_ISO9660;
        const plan = planIsoImage(files, { label });
        let isoMaker = () => plan.streamBytes();
        if (signingKeyObj) {
          const digest = await hashIsoStreamForSigning(isoMaker());
          const env = buildSignatureEnvelope(digest, signingKeyObj);
          const origMaker = isoMaker;
          isoMaker = () => injectIsoSignature(origMaker(), env);
        }
        if (volCompress) {
          flags |= FLAG_GZIP;
          const gzBuf = await gzipAsyncIterable(isoMaker());
          streamLen = gzBuf.length;
          makeStream = async function* () {
            yield gzBuf;
          };
        } else {
          streamLen = plan.totalBytes;
          makeStream = isoMaker;
        }
      } else {
        const useGzip = v.compress !== undefined ? v.compress : true;
        if (useGzip) flags |= FLAG_GZIP;
        const buf = await packFilesToStream(files, { compress: useGzip });
        streamLen = buf.length;
        makeStream = async function* () {
          yield buf;
        };
      }
    }

    const counts = calculateVolumeBlockCounts(streamLen, blockSize);
    preparedVolumes.push({
      keys: resolvedKeys,
      label,
      flags,
      format: volFormat,
      compressed: (flags & FLAG_GZIP) !== 0,
      fileCount,
      streamLen,
      makeStream,
      ...counts,
    });
  }

  const requiredBlocks = preparedVolumes.reduce((sum, v) => sum + v.totalBlocks, 0);
  const hiddenMinBytes = HEADER_SIZE + requiredBlocks * blockSize;
  const minRequiredBytes = mirageBaseOffset + hiddenMinBytes;

  let finalSize;
  if (totalSize != null) {
    finalSize = parseSize(totalSize);
    if (finalSize < minRequiredBytes) {
      throw new Error(
        `Requested container size (${formatBytes(finalSize)}) is too small; need at least ${formatBytes(minRequiredBytes)} for public region + all hidden volumes`,
      );
    }
  } else {
    const padded = mirageBaseOffset + Math.ceil(hiddenMinBytes * (1 + paddingPercent / 100));
    if (parsedShardSize != null) {
      // Round up to an exact whole number of uniform shards so every shard is identical in size!
      const shardCount = Math.max(1, Math.ceil(padded / parsedShardSize));
      finalSize = shardCount * parsedShardSize;
    } else {
      const minMiB = Math.max(1, Math.ceil(padded / (1024 * 1024)));
      finalSize = minMiB * 1024 * 1024;
    }
  }

  const totalBlockSlots = Math.floor((finalSize - mirageBaseOffset - HEADER_SIZE) / blockSize);
  if (totalBlockSlots < requiredBlocks) {
    throw new Error('Not enough block slots in container');
  }

  // Allocate & pre-fill container/shards with CSPRNG noise
  const writer = await ShardRandomWriter.create(outputPath, finalSize, parsedShardSize);
  const containerSalt = crypto.randomBytes(SALT_SIZE);
  const headerBuf = crypto.randomBytes(HEADER_SIZE);
  containerSalt.copy(headerBuf, 0);

  const slotPool = Array.from({ length: SLOT_COUNT }, (_, i) => i);
  secureShuffle(slotPool);

  const blockPool = Array.from({ length: totalBlockSlots }, (_, i) => i);
  secureShuffle(blockPool);
  let nextPoolPos = 0;

  const payloadCap = blockSize - TAG_SIZE;
  const perIndex = indexEntriesPerBlock(blockSize);
  const summaryVolumes = [];
  let nextSlotPos = 0;

  try {
    // Write unencrypted polyglot public ISO region at offset 0 (if configured)
    if (publicPlan) {
      let pubOff = 0;
      for await (const chunk of publicPlan.streamBytes()) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        await writer.writeAt(pubOff, buf);
        pubOff += buf.length;
      }
      if (pubOff !== publicIsoSize) {
        throw new Error(`Public ISO size mismatch: expected ${publicIsoSize}, wrote ${pubOff}`);
      }
    }

    for (let i = 0; i < preparedVolumes.length; i++) {
      const pv = preparedVolumes[i];
      const volumeKey = crypto.randomBytes(32);

      const dataBlockIds = [];
      for (let d = 0; d < pv.dataBlocks; d++) {
        dataBlockIds.push(blockPool[nextPoolPos++]);
      }
      const indexBlockIds = [];
      for (let ix = 0; ix < pv.indexBlocks; ix++) {
        indexBlockIds.push(blockPool[nextPoolPos++]);
      }

      // Stream volume payload into encrypted data blocks (O(1) RAM)
      let blockIdx = 0;
      let blockFill = 0;
      const plainBlock = Buffer.alloc(payloadCap);
      let totalStreamed = 0;

      for await (const chunk of pv.makeStream()) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        let off = 0;
        while (off < buf.length) {
          const take = Math.min(payloadCap - blockFill, buf.length - off);
          buf.copy(plainBlock, blockFill, off, off + take);
          blockFill += take;
          off += take;
          totalStreamed += take;

          if (blockFill === payloadCap) {
            const physId = dataBlockIds[blockIdx];
            const enc = encryptBlock(volumeKey, containerSalt, BLOCK_TYPE_DATA, blockIdx, physId, plainBlock);
            await writer.writeAt(mirageBaseOffset + HEADER_SIZE + physId * blockSize, enc);
            blockIdx++;
            blockFill = 0;
          }
        }
      }

      if (blockFill > 0) {
        crypto.randomFillSync(plainBlock, blockFill, payloadCap - blockFill);
        const physId = dataBlockIds[blockIdx];
        const enc = encryptBlock(volumeKey, containerSalt, BLOCK_TYPE_DATA, blockIdx, physId, plainBlock);
        await writer.writeAt(mirageBaseOffset + HEADER_SIZE + physId * blockSize, enc);
        blockIdx++;
      }

      if (totalStreamed !== pv.streamLen || blockIdx !== pv.dataBlocks) {
        throw new Error(`Stream length mismatch while encrypting volume "${pv.label}"`);
      }

      // Write encrypted index block chain
      for (let ix = 0; ix < pv.indexBlocks; ix++) {
        const physId = indexBlockIds[ix];
        const nextPhysId = ix + 1 < pv.indexBlocks ? indexBlockIds[ix + 1] : NO_BLOCK;
        const sliceStart = ix * perIndex;
        const sliceEnd = Math.min(sliceStart + perIndex, dataBlockIds.length);
        const count = sliceEnd - sliceStart;

        const plain = Buffer.alloc(payloadCap);
        plain.writeUInt32BE(nextPhysId >>> 0, 0);
        plain.writeUInt32BE(count >>> 0, 4);
        for (let k = 0; k < count; k++) {
          plain.writeUInt32BE(dataBlockIds[sliceStart + k] >>> 0, 8 + k * 4);
        }
        const usedLen = 8 + count * 4;
        if (usedLen < payloadCap) {
          crypto.randomFillSync(plain, usedLen, payloadCap - usedLen);
        }
        const enc = encryptBlock(volumeKey, containerSalt, BLOCK_TYPE_INDEX, ix, physId, plain);
        await writer.writeAt(mirageBaseOffset + HEADER_SIZE + physId * blockSize, enc);
      }

      const descriptor = encodeVolumeDescriptor({
        flags: pv.flags,
        blockSize,
        volumeKey,
        indexBlockId: indexBlockIds.length > 0 ? indexBlockIds[0] : NO_BLOCK,
        streamLen: pv.streamLen,
        dataBlockCount: pv.dataBlocks,
        label: pv.label,
      });
      // Wrap the same volume descriptor into one independent random header slot per key
      for (const k of pv.keys) {
        const slotIndex = slotPool[nextSlotPos++];
        const masterKey = deriveMasterKey(k.passphrase, containerSalt, k.keyfileBytes);
        const encSlot = encryptSlot(masterKey, containerSalt, slotIndex, descriptor);
        encSlot.copy(headerBuf, SALT_SIZE + slotIndex * SLOT_SIZE);
      }

      summaryVolumes.push({
        label: pv.label,
        format: pv.format,
        fileCount: pv.fileCount,
        compressed: pv.compressed,
        streamBytes: pv.streamLen,
        blocksUsed: pv.totalBlocks,
        keyCount: pv.keys.length,
      });
    }

    // Write final hidden Mirage header region at mirageBaseOffset
    await writer.writeAt(mirageBaseOffset, headerBuf);
  } finally {
    await writer.close();
  }

  let parityInfo = null;
  if (parityCount > 0) {
    if (parsedShardSize == null) {
      throw new Error('parityCount requires --shard-size (uniform shards)');
    }
    parityInfo = await generateParityShards({
      shardsDir: outputPath,
      parityCount,
      dataShards: writer.shardFiles.length,
    });
  }

  return {
    outputPath: path.resolve(outputPath),
    isSharded: parsedShardSize != null,
    shardSize: parsedShardSize,
    shardCount: writer.shardFiles.length,
    parityCount: parityInfo ? parityInfo.parityShards : 0,
    totalShardFiles: parityInfo ? parityInfo.totalShards : writer.shardFiles.length,
    shardFiles: writer.shardFiles,
    parityFiles: parityInfo ? parityInfo.parityFiles : [],
    signed: Boolean(signingKeyObj),
    hasPublicRegion: hasPublic,
    publicLabel: hasPublic ? publicLabel : null,
    publicIsoSize,
    publicFileCount,
    mirageBaseOffset,
    totalSize: finalSize,
    blockSize,
    totalBlockSlots,
    usedBlocks: requiredBlocks,
    freeNoiseBlocks: totalBlockSlots - requiredBlocks,
    volumes: summaryVolumes,
  };
}

/**
 * An unlocked volume handle backed directly by a ShardReader (single .img or directory of shards).
 * Provides O(1) random-access decrypted reads (with LRU block cache) for live WebDAV/NBD mounting
 * and sequential streaming for ISO export / extraction.
 */
export class OpenedVolume {
  constructor(shardReader, containerSalt, descriptor, dataBlockIds, mirageBaseOffset = 0) {
    this.shardReader = shardReader;
    this.containerSalt = containerSalt;
    this.descriptor = descriptor;
    this.dataBlockIds = dataBlockIds;
    this.mirageBaseOffset = mirageBaseOffset;
    this.payloadCap = descriptor.blockSize - TAG_SIZE;
    this._cache = new Map();
    this._maxCacheBlocks = 64; // ~4 MiB LRU cache
    this._decompressedIsoCache = null;
  }

  get isIso() {
    return (this.descriptor.flags & FLAG_ISO9660) !== 0;
  }

  get isBlockPatch() {
    return (this.descriptor.flags & FLAG_BLOCK_PATCH) !== 0;
  }

  get isCompressed() {
    return (this.descriptor.flags & FLAG_GZIP) !== 0;
  }

  get label() {
    return this.descriptor.label;
  }

  get streamLen() {
    return this.descriptor.streamLen;
  }

  async _readDataBlock(logicalIndex) {
    if (this._cache.has(logicalIndex)) {
      const hit = this._cache.get(logicalIndex);
      this._cache.delete(logicalIndex);
      this._cache.set(logicalIndex, hit);
      return hit;
    }
    const physId = this.dataBlockIds[logicalIndex];
    const offset = this.mirageBaseOffset + HEADER_SIZE + physId * this.descriptor.blockSize;
    const enc = await this.shardReader.readAt(offset, this.descriptor.blockSize);
    const plain = decryptBlock(
      this.descriptor.volumeKey,
      this.containerSalt,
      BLOCK_TYPE_DATA,
      logicalIndex,
      physId,
      enc,
    );
    this._cache.set(logicalIndex, plain);
    if (this._cache.size > this._maxCacheBlocks) {
      const oldestKey = this._cache.keys().next().value;
      this._cache.delete(oldestKey);
    }
    return plain;
  }

  /**
   * Read an arbitrary byte range [offset, offset + length) from the raw (uncompressed) volume stream.
   */
  async readStreamRange(offset, length) {
    if (length <= 0 || offset >= this.streamLen) return Buffer.alloc(0);
    const clampedLen = Math.min(length, this.streamLen - offset);
    const out = Buffer.alloc(clampedLen);
    let remaining = clampedLen;
    let dstOff = 0;
    let curOff = offset;

    while (remaining > 0) {
      const blkIdx = Math.floor(curOff / this.payloadCap);
      const inBlkOff = curOff % this.payloadCap;
      const take = Math.min(remaining, this.payloadCap - inBlkOff);
      const plain = await this._readDataBlock(blkIdx);
      plain.copy(out, dstOff, inBlkOff, inBlkOff + take);
      remaining -= take;
      dstOff += take;
      curOff += take;
    }
    return out;
  }

  /**
   * Stream all decrypted raw stream bytes sequentially (still compressed if `isCompressed`).
   */
  async *streamRawBytes() {
    let remaining = this.streamLen;
    for (let d = 0; d < this.dataBlockIds.length; d++) {
      const plain = await this._readDataBlock(d);
      const take = Math.min(this.payloadCap, remaining);
      remaining -= take;
      yield plain.subarray(0, take);
    }
  }

  /**
   * Stream decrypted, decompressed payload bytes (for ISO export, etc.).
   */
  async *streamDecodedBytes() {
    if (!this.isCompressed) {
      yield* this.streamRawBytes();
      return;
    }
    const gunzip = zlib.createGunzip();
    const feed = (async () => {
      try {
        for await (const c of this.streamRawBytes()) {
          if (!gunzip.write(c)) {
            await new Promise((r) => gunzip.once('drain', r));
          }
        }
        gunzip.end();
      } catch (err) {
        gunzip.destroy(err);
      }
    })();
    feed.catch(() => {});
    for await (const chunk of gunzip) {
      yield chunk;
    }
  }

  /**
   * Return random-access `{ readRange, totalSize }` for the ISO image.
   * For uncompressed ISO volumes (default), this is O(1) zero-copy random access directly over shards!
   * For compressed ISO volumes, decompresses into memory on first open.
   */
  async getIsoByteSource() {
    if (!this.isIso) {
      throw new Error('Volume is stored in MFS archive format, not ISO 9660');
    }
    if (!this.isCompressed) {
      return {
        totalSize: this.streamLen,
        readRange: (off, len) => this.readStreamRange(off, len),
      };
    }
    if (!this._decompressedIsoCache) {
      const chunks = [];
      let total = 0;
      for await (const c of this.streamDecodedBytes()) {
        chunks.push(c);
        total += c.length;
      }
      this._decompressedIsoCache = Buffer.concat(chunks, total);
    }
    const buf = this._decompressedIsoCache;
    return {
      totalSize: buf.length,
      readRange: async (off, len) => buf.subarray(off, Math.min(buf.length, off + len)),
    };
  }

  async openIso() {
    const src = await this.getIsoByteSource();
    return IsoReader.open(src.readRange, src.totalSize);
  }

  async close() {
    this._cache.clear();
    this._decompressedIsoCache = null;
    if (!this._sharedReader) {
      await this.shardReader.close();
    }
  }
}

async function resolveDataBlockIds(shardReader, containerSalt, descriptor, mirageBaseOffset = 0) {
  const { volumeKey, blockSize, indexBlockId, dataBlockCount } = descriptor;
  const perIndex = indexEntriesPerBlock(blockSize);
  const dataBlockIds = [];
  if (dataBlockCount > 0 && indexBlockId !== NO_BLOCK) {
    let curPhysId = indexBlockId;
    let ixLogical = 0;
    const seen = new Set();
    while (curPhysId !== NO_BLOCK) {
      if (seen.has(curPhysId)) throw new Error('Cycle detected in volume index chain');
      seen.add(curPhysId);
      const enc = await shardReader.readAt(mirageBaseOffset + HEADER_SIZE + curPhysId * blockSize, blockSize);
      const plain = decryptBlock(volumeKey, containerSalt, BLOCK_TYPE_INDEX, ixLogical, curPhysId, enc);
      const nextPhysId = plain.readUInt32BE(0);
      const count = plain.readUInt32BE(4);
      if (count > perIndex) throw new Error('Corrupt index block entry count');
      for (let k = 0; k < count; k++) {
        dataBlockIds.push(plain.readUInt32BE(8 + k * 4));
      }
      curPhysId = nextPhysId;
      ixLogical++;
    }
  }
  if (dataBlockIds.length !== dataBlockCount) {
    throw new Error(`Index block count mismatch: expected ${dataBlockCount}, got ${dataBlockIds.length}`);
  }
  return dataBlockIds;
}

/**
 * Open an unencrypted public region (if present) and/or unlock ALL hidden volumes matching
 * any key in `keys` (`Array<{ passphrase, keyfile? } | string>`), sharing one ShardReader.
 */
export async function openVolumes({
  imagePath,
  keys = [],
  includePublic = true,
  headerOverridePath = null,
  verifyPublicKey = null,
}) {
  const pubKeyObj = verifyPublicKey ? await readPublicKey(verifyPublicKey) : null;
  const shardReader = await ShardReader.open(imagePath);
  try {
    const layout = await detectContainerLayout(shardReader);
    const { hasPublicRegion, publicIsoSize, mirageBaseOffset } = layout;

    let publicIso = null;
    if (hasPublicRegion && includePublic) {
      const pubSource = {
        totalSize: publicIsoSize,
        readRange: (off, len) => shardReader.readAt(off, len),
      };
      if (pubKeyObj) {
        await verifyIsoByteSourceSignature(pubSource, pubKeyObj);
      }
      publicIso = await IsoReader.open(pubSource.readRange, publicIsoSize);
    }

    const volumes = [];
    const seenVolumeFingerprints = new Set();
    let unmatchedCount = 0;
    let duplicateKeyMatches = 0;

    const keyList = Array.isArray(keys) ? keys : [];
    if (keyList.length > 0) {
      let headerBuf = null;
      if (headerOverridePath) {
        headerBuf = await fsp.readFile(path.resolve(headerOverridePath));
        if (headerBuf.length !== HEADER_SIZE) {
          throw new Error(`Invalid header override size: expected ${HEADER_SIZE} bytes, got ${headerBuf.length}`);
        }
      } else if (shardReader.totalSize >= mirageBaseOffset + HEADER_SIZE) {
        headerBuf = await shardReader.readAt(mirageBaseOffset, HEADER_SIZE);
      }

      if (!headerBuf) {
        if (!publicIso) {
          throw new Error('No matching volume found for the provided keys');
        }
        unmatchedCount = keyList.length;
      } else {
        const containerSalt = Buffer.from(headerBuf.subarray(0, SALT_SIZE));

        for (const rawKey of keyList) {
          const norm = await normalizeKeyInput(rawKey);
          const passphrase = norm.passphrase;
          const keyfileBytes = norm.keyfileBytes;
          const effectivePubKey = pubKeyObj || norm.verifyPublicKey;

          const masterKey = deriveMasterKey(passphrase, containerSalt, keyfileBytes);
          const matchedDescriptors = [];
          for (let slotIndex = 0; slotIndex < SLOT_COUNT; slotIndex++) {
            const off = SALT_SIZE + slotIndex * SLOT_SIZE;
            const slotBytes = headerBuf.subarray(off, off + SLOT_SIZE);
            const plain = decryptSlot(masterKey, containerSalt, slotIndex, slotBytes);
            if (plain) {
              const parsed = decodeVolumeDescriptor(plain);
              if (parsed) {
                matchedDescriptors.push(parsed);
              }
            }
          }

          if (matchedDescriptors.length === 0) {
            unmatchedCount++;
            continue;
          }

          const keyId = crypto
            .createHash('sha256')
            .update(Buffer.from(passphrase, 'utf8'))
            .update(Buffer.from([0]))
            .update(keyfileBytes ?? Buffer.alloc(0))
            .digest('hex');

          for (const descriptor of matchedDescriptors) {
            const volFp = `${descriptor.volumeKey.toString('hex')}:${descriptor.indexBlockId}`;
            if (seenVolumeFingerprints.has(volFp)) {
              duplicateKeyMatches++;
              continue;
            }
            seenVolumeFingerprints.add(volFp);

            const dataBlockIds = await resolveDataBlockIds(
              shardReader,
              containerSalt,
              descriptor,
              mirageBaseOffset,
            );
            const vol = new OpenedVolume(shardReader, containerSalt, descriptor, dataBlockIds, mirageBaseOffset);
            vol._sharedReader = true;
            vol.pinnedPublicKey = norm.verifyPublicKey || null;
            vol.matchedKeyId = keyId;

            if (effectivePubKey && vol.isIso) {
              const isoSrc = await vol.getIsoByteSource();
              await verifyIsoByteSourceSignature(isoSrc, effectivePubKey);
            }

            volumes.push(vol);
          }
        }
      }
    }

    if (volumes.length === 0 && !publicIso) {
      throw new Error('No matching volume found for any of the provided keys');
    }

    return {
      shardReader,
      hasPublicRegion,
      publicIsoSize,
      mirageBaseOffset,
      publicIso,
      volumes,
      unmatchedCount,
      duplicateKeyMatches,
      async openUnifiedIsoView({ merge = false, includePublicInView = true } = {}) {
        const mounts = [];
        if (publicIso && includePublicInView) {
          mounts.push({ label: publicIso.volumeLabel || 'PUBLIC', iso: publicIso });
        }
        for (const v of volumes) {
          if (v.isIso) {
            const iso = await v.openIso();
            mounts.push({ label: v.label || iso.volumeLabel, iso });
          }
        }
        if (mounts.length === 0) {
          throw new Error('No ISO 9660 volumes available to mount');
        }
        if (mounts.length === 1 && !merge) {
          return mounts[0].iso;
        }
        return new MultiVolumeIsoView(mounts, { merge });
      },
      async close() {
        for (const v of volumes) {
          v._cache.clear();
          v._decompressedIsoCache = null;
        }
        await shardReader.close();
      },
    };
  } catch (err) {
    await shardReader.close();
    throw err;
  }
}

/**
 * Open a base container/shard directory with 0 or more ordered patch containers (`patchPaths`).
 *
 * Supports BOTH:
 *  - File-level overlay patches (ISO volumes with added/replaced files + `.mirage-whiteouts.json` deletions)
 *  - Block-level binary ISO diffs (`MBP1` / `FLAG_BLOCK_PATCH`) — patches the raw byte stream so
 *    WebDAV, Linux NBD, and `unlock` (bit-exact updated `.iso`) all work on-the-fly!
 */
export async function openPatchedSession({
  imagePath,
  patchPaths = [],
  keys = [],
  includePublic = true,
  headerOverridePath = null,
  verifyPublicKey = null,
}) {
  const pubKeyObj = verifyPublicKey ? await readPublicKey(verifyPublicKey) : null;
  const baseSession = await openVolumes({
    imagePath,
    keys,
    includePublic,
    headerOverridePath,
    verifyPublicKey: pubKeyObj,
  });
  const extraSessions = [];

  try {
    // Track public ISO overlay layers
    const publicLayers = baseSession.publicIso ? [baseSession.publicIso] : [];
    let publicLabel = baseSession.publicIso?.volumeLabel || 'PUBLIC';

    // Track encrypted volumes with their base handle + stacked block patches + stacked file overlay patches
    const volEntries = baseSession.volumes.map((vol) => ({
      label: vol.label,
      matchedKeyId: vol.matchedKeyId,
      baseVol: vol,
      blockPatches: [], // parsed MBP1 patches in order
      filePatchVols: [], // OpenedVolume (ISO) file overlays in order
      _isoCache: null,
      _byteSourceCache: null,
    }));

    for (const patchPath of patchPaths) {
      let patchSession = null;
      try {
        patchSession = await openVolumes({
          imagePath: patchPath,
          keys,
          includePublic,
          verifyPublicKey: pubKeyObj,
        });
      } catch (err) {
        if (/Signature verification failed/.test(err.message)) {
          throw err;
        }
        // Patch container had no public region and didn't match any of this user's keys -> skip silently
        continue;
      }
      extraSessions.push(patchSession);

      if (patchSession.publicIso) {
        publicLayers.push(patchSession.publicIso);
        if (!publicLabel) publicLabel = patchSession.publicIso.volumeLabel || 'PUBLIC';
      }

      for (const pVol of patchSession.volumes) {
        // Match target volume by (same key + same label) first, then same key (if unique), then same label
        let target = null;
        if (pVol.matchedKeyId && pVol.label) {
          target = volEntries.find((e) => e.matchedKeyId === pVol.matchedKeyId && e.label === pVol.label);
        }
        if (!target && pVol.matchedKeyId) {
          const sameKey = volEntries.filter((e) => e.matchedKeyId === pVol.matchedKeyId);
          if (sameKey.length === 1) target = sameKey[0];
        }
        if (!target && pVol.label) {
          target = volEntries.find((e) => e.label === pVol.label);
        }

        if (pVol.isBlockPatch) {
          if (!target) {
            throw new Error(`Block patch volume [${pVol.label}] has no matching base volume`);
          }
          const chunks = [];
          let total = 0;
          for await (const c of pVol.streamDecodedBytes()) {
            chunks.push(c);
            total += c.length;
          }
          const rawPatchBuf = Buffer.concat(chunks, total);
          const effPatchVerifyKey = pubKeyObj || pVol.pinnedPublicKey || target.baseVol.pinnedPublicKey;
          if (effPatchVerifyKey) {
            verifyBlockPatchBuffer(rawPatchBuf, effPatchVerifyKey);
          }
          const parsed = parseBlockPatch(rawPatchBuf);
          target.blockPatches.push(parsed);
        } else if (pVol.isIso) {
          if (target) {
            target.filePatchVols.push(pVol);
          } else {
            // Patch introduces a brand new hidden volume
            volEntries.push({
              label: pVol.label,
              matchedKeyId: pVol.matchedKeyId,
              baseVol: pVol,
              blockPatches: [],
              filePatchVols: [],
              _isoCache: null,
              _byteSourceCache: null,
            });
          }
        }
      }
    }

    // Build lazy-cached public view
    let publicView = null;
    if (publicLayers.length === 1) {
      publicView = publicLayers[0];
    } else if (publicLayers.length > 1) {
      publicView = await OverlayIsoView.create(publicLayers, publicLabel);
    }

    // Wrap each volume entry with unified `getIsoByteSource()` and `openIso()` methods
    const patchedVolumes = volEntries.map((entry) => ({
      label: entry.label,
      isIso: entry.baseVol.isIso,
      isCompressed: entry.baseVol.isCompressed,
      patchCount: entry.blockPatches.length + entry.filePatchVols.length,
      blockPatchCount: entry.blockPatches.length,
      filePatchCount: entry.filePatchVols.length,
      async getIsoByteSource() {
        if (entry.filePatchVols.length > 0) {
          throw new Error(
            `Volume [${entry.label}] has file-level overlay patches; use WebDAV mount or unlock --combined for file overlays, or use block patches (diff-iso) for raw byte/NBD mounting.`,
          );
        }
        if (!entry._byteSourceCache) {
          let src = await entry.baseVol.getIsoByteSource();
          for (const bp of entry.blockPatches) {
            src = createPatchedByteSource(src, bp);
          }
          entry._byteSourceCache = src;
        }
        return entry._byteSourceCache;
      },
      async openIso() {
        if (entry._isoCache) return entry._isoCache;
        // Start with base ISO (with any block-level binary patches applied underneath!)
        let baseSrc = await entry.baseVol.getIsoByteSource();
        for (const bp of entry.blockPatches) {
          baseSrc = createPatchedByteSource(baseSrc, bp);
        }
        const baseIso = await IsoReader.open(baseSrc.readRange, baseSrc.totalSize);
        if (entry.filePatchVols.length === 0) {
          entry._isoCache = baseIso;
          return baseIso;
        }
        const layers = [baseIso];
        for (const fpv of entry.filePatchVols) {
          layers.push(await fpv.openIso());
        }
        entry._isoCache = await OverlayIsoView.create(layers, entry.label || baseIso.volumeLabel);
        return entry._isoCache;
      },
      async *streamRawIsoBytes() {
        const src = await this.getIsoByteSource();
        const chunkSize = 256 * 1024;
        for (let off = 0; off < src.totalSize; off += chunkSize) {
          yield await src.readRange(off, Math.min(chunkSize, src.totalSize - off));
        }
      },
    }));

    return {
      shardReader: baseSession.shardReader,
      hasPublicRegion: Boolean(publicView),
      publicIsoSize: baseSession.publicIsoSize,
      publicView,
      publicPatchCount: Math.max(0, publicLayers.length - (baseSession.publicIso ? 1 : 0)),
      volumes: patchedVolumes,
      unmatchedCount: baseSession.unmatchedCount,
      duplicateKeyMatches: baseSession.duplicateKeyMatches,
      patchContainersLoaded: extraSessions.length,
      async openUnifiedIsoView({ merge = false, includePublicInView = true } = {}) {
        const mounts = [];
        if (publicView && includePublicInView) {
          mounts.push({ label: publicView.volumeLabel || 'PUBLIC', iso: publicView });
        }
        for (const v of patchedVolumes) {
          if (v.isIso) {
            const iso = await v.openIso();
            mounts.push({ label: v.label || iso.volumeLabel, iso });
          }
        }
        if (mounts.length === 0) {
          throw new Error('No ISO 9660 volumes available to mount');
        }
        if (mounts.length === 1 && !merge) {
          return mounts[0].iso;
        }
        return new MultiVolumeIsoView(mounts, { merge });
      },
      async close() {
        for (const s of extraSessions) {
          await s.close().catch(() => {});
        }
        await baseSession.close();
      },
    };
  } catch (err) {
    for (const s of extraSessions) await s.close().catch(() => {});
    await baseSession.close().catch(() => {});
    throw err;
  }
}

/**
 * Helper to create a file-level overlay patch container by diffing oldDir vs newDir.
 * Can store the patch in the unencrypted public region and/or encrypted under key(s).
 */
export async function createFilePatchContainer({
  outputPath,
  publicDiff = null, // { baseDir, newDir, label? }
  volumeDiffs = [], // [{ passphrase?, passphrases?, keys?, keyfile?, baseDir, newDir, label? }]
  signPrivateKey = null,
  parityCount = 0,
  shardSize = null,
  totalSize = null,
  paddingPercent = 25,
}) {
  let publicFiles = null;
  let publicSummary = null;
  if (publicDiff) {
    const diff = await computeDirectoryDiff(publicDiff.baseDir, publicDiff.newDir);
    publicFiles = diff.patchFiles;
    publicSummary = {
      label: publicDiff.label || 'PUBLIC',
      added: diff.added.length,
      modified: diff.modified.length,
      deleted: diff.deleted.length,
    };
  }

  const volumes = [];
  const diffSummaries = [];
  for (const vd of volumeDiffs) {
    const diff = await computeDirectoryDiff(vd.baseDir, vd.newDir);
    volumes.push({
      passphrase: vd.passphrase,
      passphrases: vd.passphrases,
      keys: vd.keys,
      keyfile: vd.keyfile,
      label: vd.label || 'PATCH',
      files: diff.patchFiles,
    });
    diffSummaries.push({
      label: vd.label || 'PATCH',
      added: diff.added.length,
      modified: diff.modified.length,
      deleted: diff.deleted.length,
    });
  }

  const res = await createContainer({
    outputPath,
    publicFiles,
    publicLabel: publicDiff?.label || 'PUBLIC',
    volumes,
    signPrivateKey,
    parityCount,
    shardSize,
    totalSize,
    paddingPercent,
  });

  return { ...res, publicSummary, diffSummaries };
}

/**
 * Helper to create a block-level binary ISO diff patch container (MBP1) for one or more ISOs.
 */
export async function createBlockPatchContainer({
  outputPath,
  isoDiffs, // [{ passphrase?, passphrases?, keys?, keyfile?, baseIsoPath, newIsoPath, label?, chunkSize? }]
  signPrivateKey = null,
  parityCount = 0,
  shardSize = null,
  totalSize = null,
  paddingPercent = 25,
}) {
  const volumes = [];
  const diffSummaries = [];
  for (const item of isoDiffs) {
    const built = await buildBlockPatch(item.baseIsoPath, item.newIsoPath, {
      chunkSize: item.chunkSize || 2048,
    });
    volumes.push({
      passphrase: item.passphrase,
      passphrases: item.passphrases,
      keys: item.keys,
      keyfile: item.keyfile,
      label: item.label || 'ISO_PATCH',
      blockPatchBuffer: built.patchBuffer,
      compress: item.compress !== undefined ? item.compress : true,
    });
    diffSummaries.push({
      label: item.label || 'ISO_PATCH',
      baseSize: built.baseSize,
      newSize: built.newSize,
      extentCount: built.extentCount,
      changedBytes: built.changedBytes,
      patchBytes: built.patchBuffer.length,
    });
  }

  const res = await createContainer({
    outputPath,
    volumes,
    signPrivateKey,
    parityCount,
    shardSize,
    totalSize,
    paddingPercent,
  });

  return { ...res, diffSummaries };
}

/**
 * Generate a tiny 64 KiB replacement header override (`header_v2.img`) that rotates, adds, or
 * revokes volume decryption keys WITHOUT touching or re-encrypting gigabytes of base shards!
 *
 * Preserves the original `container_salt` (so all existing encrypted data/index blocks remain
 * valid) while generating brand-new shuffled encrypted header slots for the specified volumes
 * and overwriting revoked slots with CSPRNG noise.
 *
 * updates: Array<{
 *   oldPassphrase: string,
 *   oldKeyfile?: string | Buffer,
 *   newKeys: Array<string | { passphrase: string, keyfile?: string | Buffer }>,
 *   newLabel?: string,
 * }>
 */
export async function rotateHeader({
  imagePath,
  currentHeaderPath = null,
  outputHeaderPath,
  updates,
}) {
  if (!Array.isArray(updates) || updates.length === 0) {
    throw new Error('rotateHeader requires at least one volume entry in updates[]');
  }

  const reader = await ShardReader.open(imagePath);
  let oldHeader;
  try {
    const layout = await detectContainerLayout(reader);
    if (currentHeaderPath) {
      oldHeader = await fsp.readFile(path.resolve(currentHeaderPath));
      if (oldHeader.length !== HEADER_SIZE) {
        throw new Error(`Invalid currentHeaderPath size: expected ${HEADER_SIZE}`);
      }
    } else {
      oldHeader = await reader.readAt(layout.mirageBaseOffset, HEADER_SIZE);
    }
  } finally {
    await reader.close();
  }

  const containerSalt = Buffer.from(oldHeader.subarray(0, SALT_SIZE));
  const newHeader = crypto.randomBytes(HEADER_SIZE);
  containerSalt.copy(newHeader, 0);

  const slotPool = Array.from({ length: SLOT_COUNT }, (_, i) => i);
  secureShuffle(slotPool);
  let nextSlotPos = 0;

  const usedKeyFingerprints = new Set();
  const rotatedSummary = [];

  for (const item of updates) {
    const oldNorm = await normalizeKeyInput(
      item.oldKeyfile != null
        ? { passphrase: item.oldPassphrase ?? '', keyfile: item.oldKeyfile }
        : (item.oldPassphrase ?? ''),
    );
    const oldMasterKey = deriveMasterKey(oldNorm.passphrase, containerSalt, oldNorm.keyfileBytes);

    const matchedDescriptors = [];
    for (let s = 0; s < SLOT_COUNT; s++) {
      const off = SALT_SIZE + s * SLOT_SIZE;
      const pt = decryptSlot(oldMasterKey, containerSalt, s, oldHeader.subarray(off, off + SLOT_SIZE));
      if (pt) {
        const parsed = decodeVolumeDescriptor(pt);
        if (parsed && (!item.matchLabel || parsed.label === item.matchLabel)) {
          matchedDescriptors.push(parsed);
        }
      }
    }
    if (matchedDescriptors.length === 0) {
      throw new Error('rotateHeader: one of the provided old keys did not match any volume in the header');
    }

    const newKeyList = Array.isArray(item.newKeys) ? item.newKeys : [];
    if (newKeyList.length === 0) {
      throw new Error(`rotateHeader: must specify at least one new key (omit volume to revoke it)`);
    }

    for (const descriptor of matchedDescriptors) {
      if (item.newLabel !== undefined) {
        descriptor.label = item.newLabel;
      }
      const plainDesc = encodeVolumeDescriptor(descriptor);
      const volFp = `${descriptor.volumeKey.toString('hex')}:${descriptor.indexBlockId}`;

      for (const nk of newKeyList) {
        const newNorm = await normalizeKeyInput(nk);
        const fp =
          volFp +
          ':' +
          crypto
            .createHash('sha256')
            .update(Buffer.from(newNorm.passphrase, 'utf8'))
            .update(Buffer.from([0]))
            .update(newNorm.keyfileBytes ?? Buffer.alloc(0))
            .digest('hex');
        if (usedKeyFingerprints.has(fp)) {
          continue;
        }
        usedKeyFingerprints.add(fp);

        if (nextSlotPos >= SLOT_COUNT) {
          throw new Error(`Exceeded maximum ${SLOT_COUNT} key slots`);
        }
        const slotIndex = slotPool[nextSlotPos++];
        const newMaster = deriveMasterKey(newNorm.passphrase, containerSalt, newNorm.keyfileBytes);
        const encSlot = encryptSlot(newMaster, containerSalt, slotIndex, plainDesc);
        encSlot.copy(newHeader, SALT_SIZE + slotIndex * SLOT_SIZE);
      }

      rotatedSummary.push({
        label: descriptor.label,
        newKeyCount: newKeyList.length,
      });
    }
  }

  const outPath = path.resolve(outputHeaderPath);
  await fsp.mkdir(path.dirname(outPath), { recursive: true });
  await fsp.writeFile(outPath, newHeader);

  return {
    outputHeaderPath: outPath,
    size: HEADER_SIZE,
    activeSlots: nextSlotPos,
    volumes: rotatedSummary,
  };
}

/**
 * Open and unlock a single hidden volume from either a single `.img` file OR a directory of `.img` shards.
 */
export async function openVolume({ imagePath, passphrase, keyfile = null }) {
  const session = await openVolumes({
    imagePath,
    keys: [{ passphrase: passphrase ?? '', keyfile }],
    includePublic: false,
  });
  const vol = session.volumes[0];
  vol._sharedReader = false;
  return vol;
}

/**
 * Combine multiple unlocked volumes (and optionally the unencrypted public region) into a single
 * native OS-mountable `.iso` file where each volume appears as its own top-level folder.
 */
export async function exportCombinedIso({
  imagePath,
  patchPaths = [],
  keys = [],
  outputIsoPath,
  label = 'MIRAGE_ALL',
  includePublic = true,
  headerOverridePath = null,
  verifyPublicKey = null,
}) {
  const session = await openPatchedSession({
    imagePath,
    patchPaths,
    keys,
    includePublic,
    headerOverridePath,
    verifyPublicKey,
  });
  const target = path.resolve(outputIsoPath);
  await fsp.mkdir(path.dirname(target), { recursive: true });

  try {
    const usedPrefixes = new Set();
    const allFiles = [];
    const labels = [];

    const isoList = [];
    if (session.publicView) {
      isoList.push({ label: session.publicView.volumeLabel || 'PUBLIC', iso: session.publicView });
    }
    for (let i = 0; i < session.volumes.length; i++) {
      const vol = session.volumes[i];
      if (!vol.isIso) {
        throw new Error(`Volume "${vol.label}" is not ISO format`);
      }
      const iso = await vol.openIso();
      isoList.push({ label: vol.label || iso.volumeLabel || `VOL_${i + 1}`, iso });
    }

    for (let i = 0; i < isoList.length; i++) {
      const { label: rawLabel, iso } = isoList[i];
      const basePrefix = String(rawLabel).replace(/[\\/\0]/g, '_').trim() || `VOL_${i + 1}`;
      let prefix = basePrefix;
      let n = 2;
      while (usedPrefixes.has(prefix)) prefix = `${basePrefix}_${n++}`;
      usedPrefixes.add(prefix);
      labels.push(prefix);

      const files = await iso.listAllFiles();
      for (const f of files) {
        allFiles.push({
          relPath: `${prefix}/${f.path}`,
          size: f.size,
          mtimeMs: f.mtimeMs,
          mode: f.mode & 0o777,
          stream: async function* () {
            const chunkSize = 256 * 1024;
            for (let off = 0; off < f.size; off += chunkSize) {
              yield await iso.readFileRange(f, off, Math.min(chunkSize, f.size - off));
            }
          },
        });
      }
    }

    const plan = planIsoImage(allFiles, { label });
    const ws = fs.createWriteStream(target);
    let written = 0;
    await new Promise((resolve, reject) => {
      ws.on('error', reject);
      (async () => {
        try {
          for await (const chunk of plan.streamBytes()) {
            written += chunk.length;
            if (!ws.write(chunk)) {
              await new Promise((r) => ws.once('drain', r));
            }
          }
          ws.end(resolve);
        } catch (err) {
          ws.destroy(err);
          reject(err);
        }
      })();
    });

    return {
      outputIsoPath: target,
      isoSize: written,
      volumeCount: isoList.length,
      fileCount: allFiles.length,
      labels,
    };
  } finally {
    await session.close();
  }
}

/**
 * List files inside the volume unlocked by passphrase (+ optional keyfile).
 */
export async function listVolume({ imagePath, passphrase, keyfile = null }) {
  const vol = await openVolume({ imagePath, passphrase, keyfile });
  try {
    if (vol.isIso) {
      const iso = await vol.openIso();
      const files = await iso.listAllFiles();
      return {
        label: vol.label || iso.volumeLabel,
        format: 'iso',
        compressed: vol.isCompressed,
        streamLen: vol.streamLen,
        shardCount: vol.shardReader.shardCount,
        entries: files.map((f) => ({
          path: f.path,
          size: f.size,
          mtimeMs: f.mtimeMs,
          mode: f.mode & 0o777,
        })),
      };
    }

    const entries = await parseArchiveStream(vol.streamRawBytes(), { compressed: vol.isCompressed });
    return {
      label: vol.label,
      format: 'mfs',
      compressed: vol.isCompressed,
      streamLen: vol.streamLen,
      shardCount: vol.shardReader.shardCount,
      entries,
    };
  } finally {
    await vol.close();
  }
}

/**
 * Extract all files from the unlocked volume into outputDir.
 */
export async function extractVolume({ imagePath, passphrase, keyfile = null, outputDir }) {
  const vol = await openVolume({ imagePath, passphrase, keyfile });
  const outRoot = path.resolve(outputDir);
  await fsp.mkdir(outRoot, { recursive: true });

  try {
    if (vol.isIso) {
      const iso = await vol.openIso();
      const files = await iso.extractAll(outRoot);
      return {
        label: vol.label || iso.volumeLabel,
        format: 'iso',
        compressed: vol.isCompressed,
        outputDir: outRoot,
        entries: files.map((f) => ({ path: f.path, size: f.size, mtimeMs: f.mtimeMs, mode: f.mode & 0o777 })),
      };
    }

    const entries = await parseArchiveStream(vol.streamRawBytes(), {
      compressed: vol.isCompressed,
      onEntry: async (meta, pipeData) => {
        const safeRel = sanitizeArchivePath(meta.path);
        const targetPath = path.resolve(outRoot, safeRel);
        if (!targetPath.startsWith(outRoot + path.sep) && targetPath !== outRoot) {
          throw new Error(`Refusing to write outside target directory: ${safeRel}`);
        }
        await fsp.mkdir(path.dirname(targetPath), { recursive: true });
        const ws = fs.createWriteStream(targetPath, { mode: meta.mode || 0o644 });
        await new Promise((resolve, reject) => {
          ws.on('error', reject);
          pipeData(async (chunk) => {
            if (!ws.write(chunk)) {
              await new Promise((r) => ws.once('drain', r));
            }
          })
            .then(() => ws.end(resolve))
            .catch((err) => {
              ws.destroy(err);
              reject(err);
            });
        });
        if (meta.mtimeMs > 0) {
          const mtime = new Date(meta.mtimeMs);
          await fsp.utimes(targetPath, mtime, mtime).catch(() => {});
        }
      },
    });
    return {
      label: vol.label,
      format: 'mfs',
      compressed: vol.isCompressed,
      outputDir: outRoot,
      entries,
    };
  } finally {
    await vol.close();
  }
}

/**
 * Unlock a volume directly to a standard, OS-mountable `.iso` file
 * (double-click on Windows/macOS, `udisksctl loop-setup` or `mount -o loop` on Linux).
 */
export async function exportVolumeIso({ imagePath, passphrase, keyfile = null, outputIsoPath }) {
  const vol = await openVolume({ imagePath, passphrase, keyfile });
  const target = path.resolve(outputIsoPath);
  await fsp.mkdir(path.dirname(target), { recursive: true });

  try {
    if (!vol.isIso) {
      throw new Error('This volume was packed in MFS archive format, not ISO format');
    }
    const ws = fs.createWriteStream(target);
    let written = 0;
    await new Promise((resolve, reject) => {
      ws.on('error', reject);
      (async () => {
        try {
          for await (const chunk of vol.streamDecodedBytes()) {
            written += chunk.length;
            if (!ws.write(chunk)) {
              await new Promise((r) => ws.once('drain', r));
            }
          }
          ws.end(resolve);
        } catch (err) {
          ws.destroy(err);
          reject(err);
        }
      })();
    });
    return {
      label: vol.label,
      outputIsoPath: target,
      isoSize: written,
    };
  } finally {
    await vol.close();
  }
}

/**
 * Forensic / randomness audit across either a single `.img`/`.iso` file OR an entire directory of shards.
 * When a polyglot unencrypted public ISO region is present at offset 0, audits the hidden encrypted
 * region `[mirageBaseOffset .. EOF)` for uniform randomness and zero leaked signatures.
 */
export async function auditContainer(targetPath, forbiddenStrings = ['MRG1', 'MFS1', 'CD001', 'mirage']) {
  const reader = await ShardReader.open(targetPath);
  try {
    const layout = await detectContainerLayout(reader);
    const scanStart = layout.mirageBaseOffset;
    const hiddenSize = reader.totalSize - scanStart;

    const counts = new Float64Array(256);
    const foundSignatures = new Set();
    const needles = forbiddenStrings.map((s) => ({ str: s, buf: Buffer.from(s, 'utf8') }));
    const maxNeedle = needles.reduce((m, n) => Math.max(m, n.buf.length), 0);

    let tail = Buffer.alloc(0);
    const chunkSize = 1024 * 1024;
    let offset = scanStart;
    while (offset < reader.totalSize) {
      const len = Math.min(chunkSize, reader.totalSize - offset);
      const chunk = await reader.readAt(offset, len);
      for (let i = 0; i < chunk.length; i++) {
        counts[chunk[i]]++;
      }
      const hay = tail.length > 0 ? Buffer.concat([tail, chunk]) : chunk;
      for (const n of needles) {
        if (hay.indexOf(n.buf) !== -1) {
          foundSignatures.add(n.str);
        }
      }
      if (maxNeedle > 1) {
        tail = hay.subarray(Math.max(0, hay.length - (maxNeedle - 1)));
      }
      offset += len;
    }

    let entropy = 0;
    const expected = hiddenSize / 256;
    let chiSquare = 0;
    for (let b = 0; b < 256; b++) {
      if (counts[b] > 0) {
        const p = counts[b] / hiddenSize;
        entropy -= p * Math.log2(p);
      }
      const diff = counts[b] - expected;
      chiSquare += (diff * diff) / expected;
    }

    return {
      targetPath: path.resolve(targetPath),
      isSharded: reader.isDirectory,
      shardCount: reader.shardCount,
      size: reader.totalSize,
      hasPublicRegion: layout.hasPublicRegion,
      publicIsoSize: layout.publicIsoSize,
      mirageBaseOffset: layout.mirageBaseOffset,
      hiddenRegionSize: hiddenSize,
      entropyBitsPerByte: Number(entropy.toFixed(6)),
      chiSquare: Number(chiSquare.toFixed(2)),
      leakedSignatures: Array.from(foundSignatures),
      passesRandomnessCheck: hiddenSize > 0 && entropy > 7.99 && foundSignatures.size === 0,
    };
  } finally {
    await reader.close();
  }
}
