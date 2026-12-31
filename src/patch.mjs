import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { collectInputFiles, sanitizeArchivePath } from './archive.mjs';
import { buildSignatureEnvelope, SIG_ENVELOPE_SIZE, verifySignatureEnvelope } from './sign.mjs';

export const BLOCK_PATCH_MAGIC = Buffer.from('MBP1', 'ascii');
export const MBP_FLAG_SIGNED = 0x0001;
export const WHITEOUT_FILENAME = '.mirage-whiteouts.json';

// ---------------------------------------------------------------------------
// 1. File-Level Overlay Patch Engine (Add / Replace / Whiteout Delete)
// ---------------------------------------------------------------------------

function normalizePathKey(p) {
  return String(p || '').replace(/^\/+|\/+$/g, '');
}

function isDeletedByWhiteouts(relPath, deletedSet) {
  if (deletedSet.size === 0) return false;
  const norm = normalizePathKey(relPath);
  if (deletedSet.has(norm)) return true;
  // Also check if any parent directory was whited out
  const parts = norm.split('/');
  let prefix = '';
  for (let i = 0; i < parts.length - 1; i++) {
    prefix = prefix ? `${prefix}/${parts[i]}` : parts[i];
    if (deletedSet.has(prefix)) return true;
  }
  return false;
}

/**
 * Parse `.mirage-whiteouts.json` from a patch IsoReader if present.
 * Returns Set<string> of normalized deleted file/directory paths.
 */
export async function readWhiteoutsFromIso(isoReader) {
  const node = await isoReader.resolvePath(WHITEOUT_FILENAME);
  if (!node || node.isDir) return new Set();
  const buf = await isoReader.readFileRange(node, 0, node.size);
  const parsed = JSON.parse(buf.toString('utf8'));
  const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.deleted) ? parsed.deleted : [];
  const out = new Set();
  for (const item of list) {
    if (typeof item === 'string' && item.trim()) {
      out.add(sanitizeArchivePath(item));
    }
  }
  return out;
}

/**
 * Read-only layered ISO filesystem combining a base IsoReader with 1+ ordered file-level patch
 * IsoReaders (`layers = [baseIso, patch1Iso, patch2Iso, ...]`, oldest to newest).
 *
 * Semantics (identical to Docker/OverlayFS):
 *  - Newer layers override files at the same path from older layers.
 *  - `.mirage-whiteouts.json` in a layer removes matching files/subtrees from older layers
 *    (unless re-added by an even newer layer).
 *  - `.mirage-whiteouts.json` itself is hidden from directory listings & path resolution.
 */
export class OverlayIsoView {
  constructor(layers, whiteoutsPerLayer, volumeLabel = null) {
    this.layers = layers; // [base, patch1, patch2, ...] (oldest -> newest)
    this.whiteouts = whiteoutsPerLayer; // Array<Set<string>> parallel to layers
    this.volumeLabel = volumeLabel || layers[0].volumeLabel || 'MIRAGE';
    this.root = {
      name: '',
      path: '',
      isDir: true,
      lba: 0,
      size: 0,
      mtimeMs: Date.now(),
      mode: 0o040555,
      _overlayDir: true,
    };
  }

  static async create(layers, volumeLabel = null) {
    const whiteouts = [];
    for (const iso of layers) {
      whiteouts.push(await readWhiteoutsFromIso(iso));
    }
    return new OverlayIsoView(layers, whiteouts, volumeLabel);
  }

  /**
   * Check whether a path from `layerIndex` is shadowed/deleted by a newer layer's whiteout.
   */
  _isDeletedAfter(relPath, layerIndex) {
    for (let i = this.layers.length - 1; i > layerIndex; i--) {
      if (isDeletedByWhiteouts(relPath, this.whiteouts[i])) {
        return true;
      }
    }
    return false;
  }

  async resolvePath(reqPath) {
    const cleaned = normalizePathKey(reqPath);
    if (!cleaned) return this.root;
    if (cleaned === WHITEOUT_FILENAME) return null;

    // Scan from newest layer down to oldest
    let foundDir = false;
    let dirMtime = 0;

    for (let i = this.layers.length - 1; i >= 0; i--) {
      const node = await this.layers[i].resolvePath(cleaned);
      if (node) {
        if (!node.isDir) {
          // If a newer layer already saw a directory at this exact path, directory wins
          if (foundDir) break;
          return { ...node, path: cleaned, _iso: this.layers[i] };
        }
        foundDir = true;
        if (node.mtimeMs > dirMtime) dirMtime = node.mtimeMs;
      }
      // If this layer whited out `cleaned` (or a parent), stop looking in older layers!
      if (isDeletedByWhiteouts(cleaned, this.whiteouts[i])) {
        break;
      }
    }

    if (foundDir) {
      const parts = cleaned.split('/');
      return {
        name: parts[parts.length - 1],
        path: cleaned,
        isDir: true,
        lba: 0,
        size: 0,
        mtimeMs: dirMtime || Date.now(),
        mode: 0o040555,
        _overlayDir: true,
      };
    }
    return null;
  }

  async readDir(dirNode) {
    const dirPath = normalizePathKey(dirNode.path);
    const merged = new Map();

    // Walk newest -> oldest so newer entries win cleanly
    for (let i = this.layers.length - 1; i >= 0; i--) {
      const layer = this.layers[i];
      const innerDir = await layer.resolvePath(dirPath);
      if (innerDir && innerDir.isDir) {
        const children = await layer.readDir(innerDir);
        for (const ch of children) {
          const fullPath = dirPath ? `${dirPath}/${ch.name}` : ch.name;
          if (fullPath === WHITEOUT_FILENAME) continue;
          if (merged.has(ch.name)) continue;
          if (this._isDeletedAfter(fullPath, i)) continue;

          merged.set(
            ch.name,
            ch.isDir
              ? {
                  name: ch.name,
                  path: fullPath,
                  isDir: true,
                  lba: 0,
                  size: 0,
                  mtimeMs: ch.mtimeMs,
                  mode: ch.mode,
                  _overlayDir: true,
                }
              : {
                  ...ch,
                  path: fullPath,
                  _iso: layer,
                },
          );
        }
      }
      // If this layer whited out the directory itself, older layers' contents of this dir are hidden
      if (dirPath && isDeletedByWhiteouts(dirPath, this.whiteouts[i])) {
        break;
      }
    }

    return Array.from(merged.values()).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }

  async listAllFiles() {
    const out = [];
    const walk = async (dirNode) => {
      const children = await this.readDir(dirNode);
      for (const ch of children) {
        if (ch.isDir) await walk(ch);
        else out.push(ch);
      }
    };
    await walk(this.root);
    return out;
  }

  async readFileRange(fileNode, start, length) {
    if (!fileNode._iso) throw new Error('Missing backing ISO layer for overlay file');
    return fileNode._iso.readFileRange(fileNode, start, length);
  }

  async extractAll(outputDir) {
    const outRoot = path.resolve(outputDir);
    await fsp.mkdir(outRoot, { recursive: true });
    const files = await this.listAllFiles();
    const chunkSize = 256 * 1024;
    for (const file of files) {
      const safeRel = sanitizeArchivePath(file.path);
      const target = path.resolve(outRoot, safeRel);
      if (!target.startsWith(outRoot + path.sep) && target !== outRoot) {
        throw new Error(`Refusing to write outside target directory: ${safeRel}`);
      }
      await fsp.mkdir(path.dirname(target), { recursive: true });
      const fh = await fsp.open(target, 'w', (file.mode & 0o777) || 0o644);
      try {
        let off = 0;
        while (off < file.size) {
          const take = Math.min(chunkSize, file.size - off);
          const buf = await this.readFileRange(file, off, take);
          await fh.write(buf, 0, buf.length, off);
          off += take;
        }
      } finally {
        await fh.close();
      }
      if (file.mtimeMs > 0) {
        const m = new Date(file.mtimeMs);
        await fsp.utimes(target, m, m).catch(() => {});
      }
    }
    return files;
  }
}

async function sha256File(absPath) {
  const h = crypto.createHash('sha256');
  const rs = fs.createReadStream(absPath, { highWaterMark: 256 * 1024 });
  for await (const c of rs) h.update(c);
  return h.digest('hex');
}

/**
 * Diff two directories (`baseDir` vs `newDir`) and return ONLY the added/modified files
 * plus a `.mirage-whiteouts.json` entry if any files were deleted.
 */
export async function computeDirectoryDiff(baseDir, newDir) {
  const oldFiles = collectInputFiles(baseDir);
  const newFiles = collectInputFiles(newDir);

  const oldMap = new Map(oldFiles.map((f) => [f.relPath, f]));
  const newMap = new Map(newFiles.map((f) => [f.relPath, f]));

  const patchFiles = [];
  const added = [];
  const modified = [];
  const deleted = [];

  for (const nf of newFiles) {
    const of = oldMap.get(nf.relPath);
    if (!of) {
      added.push(nf.relPath);
      patchFiles.push({
        relPath: nf.relPath,
        absPath: nf.absPath,
        size: nf.size,
        mtimeMs: nf.mtimeMs,
        mode: nf.mode,
      });
    } else {
      let changed = nf.size !== of.size;
      if (!changed) {
        const [hOld, hNew] = await Promise.all([sha256File(of.absPath), sha256File(nf.absPath)]);
        changed = hOld !== hNew;
      }
      if (changed) {
        modified.push(nf.relPath);
        patchFiles.push({
          relPath: nf.relPath,
          absPath: nf.absPath,
          size: nf.size,
          mtimeMs: nf.mtimeMs,
          mode: nf.mode,
        });
      }
    }
  }

  for (const of of oldFiles) {
    if (!newMap.has(of.relPath)) {
      deleted.push(of.relPath);
    }
  }

  if (deleted.length > 0) {
    const jsonBuf = Buffer.from(JSON.stringify({ version: 1, deleted }, null, 2) + '\n', 'utf8');
    patchFiles.push({
      relPath: WHITEOUT_FILENAME,
      data: jsonBuf,
      size: jsonBuf.length,
      mtimeMs: Date.now(),
      mode: 0o644,
    });
  }

  return {
    patchFiles,
    added,
    modified,
    deleted,
  };
}

// ---------------------------------------------------------------------------
// 2. Block-Level Binary Diff Engine (MBP1 — shift-aware 2 KiB ISO sector delta)
// ---------------------------------------------------------------------------

const OP_LITERAL = 0x01;
const OP_COPY_BASE = 0x02;

function fastChunkDigest(buf) {
  // 16-byte truncated SHA-256 (128-bit collision resistance, fast in OpenSSL)
  return crypto.createHash('sha256').update(buf).digest('base64url').slice(0, 22);
}

/**
 * Compute a shift-aware sparse binary delta (`MBP1`) between `baseFilePath` and `newFilePath`.
 *
 * Indexes `baseFilePath` in `chunkSize` (default 2048 B = 1 ISO sector) blocks so that even when
 * files inside a new Linux ISO shift to different sector offsets (e.g. a new file was added before
 * `filesystem.squashfs`), unchanged sectors are encoded as tiny `OP_COPY_BASE` references rather
 * than re-shipping gigabytes of shifted data!
 *
 * Returns `{ patchBuffer, baseSize, newSize, chunkSize, extentCount, changedBytes }`.
 */
export async function buildBlockPatch(baseFilePath, newFilePath, { chunkSize = 2048 } = {}) {
  const baseFh = await fsp.open(baseFilePath, 'r');
  const newFh = await fsp.open(newFilePath, 'r');
  try {
    const baseSt = await baseFh.stat();
    const newSt = await newFh.stat();
    const baseSize = baseSt.size;
    const newSize = newSt.size;

    // Pass 1: Hash base file and index full-sized chunks by content digest
    const baseHash = crypto.createHash('sha256');
    const chunkIndex = new Map(); // digest -> baseOffset (first occurrence)
    const ioBuf = Buffer.alloc(Math.max(chunkSize, 256 * 1024));

    for (let off = 0; off < baseSize; off += ioBuf.length) {
      const toRead = Math.min(ioBuf.length, baseSize - off);
      const { bytesRead } = await baseFh.read(ioBuf, 0, toRead, off);
      baseHash.update(ioBuf.subarray(0, bytesRead));
      for (let rel = 0; rel + chunkSize <= bytesRead; rel += chunkSize) {
        const key = fastChunkDigest(ioBuf.subarray(rel, rel + chunkSize));
        if (!chunkIndex.has(key)) {
          chunkIndex.set(key, off + rel);
        }
      }
    }

    // Pass 2: Walk newFilePath in chunkSize steps, emitting coalesced OP_COPY_BASE & OP_LITERAL ops
    const ops = []; // { op: OP_COPY_BASE, start, length, baseOffset } | { op: OP_LITERAL, start, length, chunks }
    let changedBytes = 0;
    const verifyBuf = Buffer.alloc(chunkSize);
    const readNewBuf = Buffer.alloc(chunkSize);

    for (let off = 0; off < newSize; off += chunkSize) {
      const nTake = Math.min(chunkSize, newSize - off);
      const { bytesRead } = await newFh.read(readNewBuf, 0, nTake, off);
      const slice = readNewBuf.subarray(0, bytesRead);

      let matchedBaseOff = -1;

      // Fast path 1: check exact same offset in base file
      if (off + bytesRead <= baseSize) {
        const { bytesRead: bRead } = await baseFh.read(verifyBuf, 0, bytesRead, off);
        if (bRead === bytesRead && verifyBuf.subarray(0, bRead).equals(slice)) {
          matchedBaseOff = off;
        }
      }

      // Fast path 2: if previous op was OP_COPY_BASE, check next contiguous base offset!
      if (matchedBaseOff === -1 && ops.length > 0 && ops[ops.length - 1].op === OP_COPY_BASE) {
        const prev = ops[ops.length - 1];
        const candidateOff = prev.baseOffset + prev.length;
        if (candidateOff + bytesRead <= baseSize) {
          const { bytesRead: bRead } = await baseFh.read(verifyBuf, 0, bytesRead, candidateOff);
          if (bRead === bytesRead && verifyBuf.subarray(0, bRead).equals(slice)) {
            matchedBaseOff = candidateOff;
          }
        }
      }

      // Shift-aware content lookup in base chunk index
      if (matchedBaseOff === -1 && bytesRead === chunkSize) {
        const candidateOff = chunkIndex.get(fastChunkDigest(slice));
        if (candidateOff !== undefined) {
          const { bytesRead: bRead } = await baseFh.read(verifyBuf, 0, chunkSize, candidateOff);
          if (bRead === chunkSize && verifyBuf.equals(slice)) {
            matchedBaseOff = candidateOff;
          }
        }
      }

      const prev = ops.length > 0 ? ops[ops.length - 1] : null;
      if (matchedBaseOff !== -1) {
        if (
          prev &&
          prev.op === OP_COPY_BASE &&
          prev.start + prev.length === off &&
          prev.baseOffset + prev.length === matchedBaseOff
        ) {
          prev.length += bytesRead;
        } else {
          ops.push({ op: OP_COPY_BASE, start: off, length: bytesRead, baseOffset: matchedBaseOff });
        }
      } else {
        const copy = Buffer.from(slice);
        changedBytes += copy.length;
        if (prev && prev.op === OP_LITERAL && prev.start + prev.length === off) {
          prev.chunks.push(copy);
          prev.length += copy.length;
        } else {
          ops.push({ op: OP_LITERAL, start: off, length: copy.length, chunks: [copy] });
        }
      }
    }

    const header = Buffer.alloc(64);
    BLOCK_PATCH_MAGIC.copy(header, 0);
    header.writeUInt16BE(2, 4); // version 2 (supports OP_LITERAL + OP_COPY_BASE)
    header.writeUInt16BE(0, 6);
    header.writeUInt32BE(chunkSize >>> 0, 8);
    header.writeBigUInt64BE(BigInt(baseSize), 12);
    header.writeBigUInt64BE(BigInt(newSize), 20);
    baseHash.digest().copy(header, 28);
    header.writeUInt32BE(ops.length >>> 0, 60);

    const parts = [header];
    for (const op of ops) {
      if (op.op === OP_COPY_BASE) {
        const rec = Buffer.alloc(1 + 8 + 4 + 8);
        rec[0] = OP_COPY_BASE;
        rec.writeBigUInt64BE(BigInt(op.start), 1);
        rec.writeUInt32BE(op.length >>> 0, 9);
        rec.writeBigUInt64BE(BigInt(op.baseOffset), 13);
        parts.push(rec);
      } else {
        const rec = Buffer.alloc(1 + 8 + 4);
        rec[0] = OP_LITERAL;
        rec.writeBigUInt64BE(BigInt(op.start), 1);
        rec.writeUInt32BE(op.length >>> 0, 9);
        parts.push(rec, ...op.chunks);
      }
    }

    const patchBuffer = Buffer.concat(parts);
    return {
      patchBuffer,
      baseSize,
      newSize,
      chunkSize,
      extentCount: ops.length,
      changedBytes,
    };
  } finally {
    await baseFh.close();
    await newFh.close();
  }
}

export function signBlockPatchBuffer(patchBuffer, privateKeyObj) {
  const copy = Buffer.from(patchBuffer);
  const flags = copy.readUInt16BE(6) | MBP_FLAG_SIGNED;
  copy.writeUInt16BE(flags, 6);
  const digest = crypto.createHash('sha256').update(copy).digest();
  const env = buildSignatureEnvelope(digest, privateKeyObj);
  return Buffer.concat([copy, env]);
}

export function verifyBlockPatchBuffer(patchBuffer, publicKeyObj) {
  if (patchBuffer.length < 64 + SIG_ENVELOPE_SIZE) {
    throw new Error('Signature verification failed: block patch is unsigned or truncated');
  }
  const flags = patchBuffer.readUInt16BE(6);
  if ((flags & MBP_FLAG_SIGNED) === 0) {
    throw new Error('Signature verification failed: block patch is unsigned');
  }
  const body = patchBuffer.subarray(0, patchBuffer.length - SIG_ENVELOPE_SIZE);
  const env = patchBuffer.subarray(patchBuffer.length - SIG_ENVELOPE_SIZE);
  const digest = crypto.createHash('sha256').update(body).digest();
  return verifySignatureEnvelope(env, digest, publicKeyObj);
}

/**
 * Parse an `MBP1` block-level binary patch buffer into sorted segments covering [0, newSize).
 */
export function parseBlockPatch(buf) {
  if (buf.length < 64 || !buf.subarray(0, 4).equals(BLOCK_PATCH_MAGIC)) {
    throw new Error('Invalid MBP1 block patch header');
  }
  const version = buf.readUInt16BE(4);
  if (version !== 2) throw new Error(`Unsupported MBP1 patch version: ${version}`);
  const flags = buf.readUInt16BE(6);
  const signed = (flags & MBP_FLAG_SIGNED) !== 0;
  const effectiveEnd = signed ? buf.length - SIG_ENVELOPE_SIZE : buf.length;
  const chunkSize = buf.readUInt32BE(8);
  const baseSize = Number(buf.readBigUInt64BE(12));
  const newSize = Number(buf.readBigUInt64BE(20));
  const baseSha256 = buf.subarray(28, 60).toString('hex');
  const opCount = buf.readUInt32BE(60);

  const segments = [];
  let off = 64;
  for (let i = 0; i < opCount; i++) {
    if (off + 13 > effectiveEnd) throw new Error('Truncated MBP1 op header');
    const op = buf[off];
    const start = Number(buf.readBigUInt64BE(off + 1));
    const length = buf.readUInt32BE(off + 9);
    off += 13;

    if (op === OP_COPY_BASE) {
      if (off + 8 > effectiveEnd) throw new Error('Truncated MBP1 copy op');
      const baseOffset = Number(buf.readBigUInt64BE(off));
      off += 8;
      segments.push({ op, start, end: start + length, baseOffset });
    } else if (op === OP_LITERAL) {
      if (off + length > effectiveEnd) throw new Error('Truncated MBP1 literal op');
      segments.push({ op, start, end: start + length, data: buf.subarray(off, off + length) });
      off += length;
    } else {
      throw new Error(`Unknown MBP1 opcode: ${op}`);
    }
  }

  return { version, flags, signed, chunkSize, baseSize, newSize, baseSha256, segments };
}

/**
 * Random-access virtual byte source applying a parsed MBP1 block patch on top of a base
 * `{ totalSize, readRange(offset, length) }` source.
 *
 * Stackable: you can chain patch1 -> patch2 -> patch3 and feed the result straight into
 * `IsoReader.open(...)`, `startNbdServer(...)`, or `unlock` to stream a bit-exact updated `.iso`!
 */
export function createPatchedByteSource(baseSource, parsedPatch) {
  const { segments, newSize } = parsedPatch;

  function findSegment(offset) {
    let lo = 0;
    let hi = segments.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const seg = segments[mid];
      if (offset < seg.start) hi = mid - 1;
      else if (offset >= seg.end) lo = mid + 1;
      else return mid;
    }
    return -1;
  }

  return {
    totalSize: newSize,
    async readRange(offset, length) {
      if (length <= 0 || offset >= newSize) return Buffer.alloc(0);
      const clamped = Math.min(length, newSize - offset);
      const out = Buffer.alloc(clamped);
      let cur = offset;
      let rem = clamped;
      let dst = 0;
      let idx = findSegment(cur);

      while (rem > 0) {
        if (idx < 0 || idx >= segments.length) {
          throw new Error(`Patch segment gap at offset ${cur}`);
        }
        const seg = segments[idx];
        const inSeg = cur - seg.start;
        const take = Math.min(rem, seg.end - cur);
        if (seg.op === OP_LITERAL) {
          seg.data.copy(out, dst, inSeg, inSeg + take);
        } else {
          const baseData = await baseSource.readRange(seg.baseOffset + inSeg, take);
          baseData.copy(out, dst, 0, baseData.length);
        }
        cur += take;
        rem -= take;
        dst += take;
        idx++;
      }
      return out;
    },
  };
}
