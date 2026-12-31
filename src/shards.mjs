import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';

/**
 * Format a shard filename like 0000.img, 0001.img, ...
 */
export function shardFileName(index, digits = 4, ext = '.img') {
  return `${String(index).padStart(digits, '0')}${ext}`;
}

/**
 * Discover shard files inside a directory (sorted naturally by filename).
 */
export async function listShardFiles(dirPath) {
  const entries = await fsp.readdir(dirPath, { withFileTypes: true });
  const imgs = entries
    .filter((e) => e.isFile() && /\.img$/i.test(e.name))
    .map((e) => e.name)
    .sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }));
  if (imgs.length === 0) {
    throw new Error(`No .img shard files found in directory: ${dirPath}`);
  }
  return imgs.map((name) => path.join(dirPath, name));
}

/**
 * Random-access read-only view across either a single .img file OR a directory of .img shards.
 * Maps a flat virtual address space [0, totalSize) transparently across all shards.
 */
export class ShardReader {
  constructor(segments, totalSize, isDirectory) {
    this.segments = segments; // [{ path, offset, size, fh }]
    this.totalSize = totalSize;
    this.isDirectory = isDirectory;
  }

  static async open(targetPath) {
    const resolved = path.resolve(targetPath);
    const stat = await fsp.stat(resolved);
    let filePaths;
    let isDirectory = false;

    if (stat.isDirectory()) {
      isDirectory = true;
      filePaths = await listShardFiles(resolved);
    } else if (stat.isFile()) {
      filePaths = [resolved];
    } else {
      throw new Error(`Unsupported container path: ${resolved}`);
    }

    const segments = [];
    let offset = 0;
    try {
      for (const fp of filePaths) {
        const st = await fsp.stat(fp);
        const fh = await fsp.open(fp, 'r');
        segments.push({ path: fp, offset, size: st.size, fh });
        offset += st.size;
      }
    } catch (err) {
      for (const seg of segments) {
        await seg.fh.close().catch(() => {});
      }
      throw err;
    }
    return new ShardReader(segments, offset, isDirectory);
  }

  get shardCount() {
    return this.segments.length;
  }

  _findSegmentIndex(virtualOffset) {
    let lo = 0;
    let hi = this.segments.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const seg = this.segments[mid];
      if (virtualOffset < seg.offset) {
        hi = mid - 1;
      } else if (virtualOffset >= seg.offset + seg.size) {
        lo = mid + 1;
      } else {
        return mid;
      }
    }
    return -1;
  }

  /**
   * Read `length` bytes starting at `virtualOffset` across any shard boundaries.
   */
  async readAt(virtualOffset, length) {
    if (length === 0) return Buffer.alloc(0);
    if (virtualOffset < 0 || virtualOffset + length > this.totalSize) {
      throw new Error(
        `Read out of bounds: offset=${virtualOffset}, length=${length}, totalSize=${this.totalSize}`,
      );
    }
    const out = Buffer.alloc(length);
    let remaining = length;
    let dstOff = 0;
    let curOff = virtualOffset;
    let segIdx = this._findSegmentIndex(curOff);

    while (remaining > 0) {
      if (segIdx < 0 || segIdx >= this.segments.length) {
        throw new Error(`Shard segment lookup failed at offset ${curOff}`);
      }
      const seg = this.segments[segIdx];
      const localOff = curOff - seg.offset;
      const toRead = Math.min(remaining, seg.size - localOff);
      const { bytesRead } = await seg.fh.read(out, dstOff, toRead, localOff);
      if (bytesRead !== toRead) {
        throw new Error(`Unexpected EOF in shard ${seg.path}`);
      }
      remaining -= toRead;
      dstOff += toRead;
      curOff += toRead;
      segIdx++;
    }
    return out;
  }

  async close() {
    for (const seg of this.segments) {
      await seg.fh.close().catch(() => {});
    }
  }
}

/**
 * Sequential streaming writer that outputs either a single .img file OR
 * a directory of uniform shard files (`0000.img`, `0001.img`, ...).
 */
export class ShardWriter {
  constructor(outputPath, shardSize = null, digits = 4) {
    this.outputPath = path.resolve(outputPath);
    this.shardSize = shardSize; // null => single file; number => directory of shards
    this.digits = digits;
    this.written = 0;
    this.files = [];
    this._fh = null;
    this._shardIndex = 0;
    this._shardWritten = 0;
  }

  async init() {
    if (this.shardSize != null) {
      if (this.shardSize < 65536) {
        throw new Error('shardSize must be at least 64 KiB (65536 bytes)');
      }
      await fsp.mkdir(this.outputPath, { recursive: true });
      // Remove any stale .img shards so joining/reading never mixes old and new shards
      const existing = await fsp.readdir(this.outputPath, { withFileTypes: true });
      for (const e of existing) {
        if (e.isFile() && /^\d+\.img$/i.test(e.name)) {
          await fsp.unlink(path.join(this.outputPath, e.name));
        }
      }
    } else {
      await fsp.mkdir(path.dirname(this.outputPath), { recursive: true });
      this._fh = await fsp.open(this.outputPath, 'w');
      this.files.push(this.outputPath);
    }
  }

  async _ensureShardHandle() {
    if (!this._fh) {
      const fp = path.join(this.outputPath, shardFileName(this._shardIndex, this.digits));
      this._fh = await fsp.open(fp, 'w');
      this.files.push(fp);
      this._shardWritten = 0;
    }
  }

  async write(buf) {
    if (buf.length === 0) return;
    if (this.shardSize == null) {
      let off = 0;
      while (off < buf.length) {
        const { bytesWritten } = await this._fh.write(buf, off, buf.length - off, this.written);
        off += bytesWritten;
        this.written += bytesWritten;
      }
      return;
    }

    let off = 0;
    while (off < buf.length) {
      await this._ensureShardHandle();
      const space = this.shardSize - this._shardWritten;
      const chunkLen = Math.min(space, buf.length - off);
      let wrote = 0;
      while (wrote < chunkLen) {
        const { bytesWritten } = await this._fh.write(
          buf,
          off + wrote,
          chunkLen - wrote,
          this._shardWritten + wrote,
        );
        wrote += bytesWritten;
      }
      off += chunkLen;
      this._shardWritten += chunkLen;
      this.written += chunkLen;

      if (this._shardWritten === this.shardSize) {
        await this._fh.close();
        this._fh = null;
        this._shardIndex++;
      }
    }
  }

  async close() {
    if (this._fh) {
      await this._fh.close();
      this._fh = null;
    }
  }
}

/**
 * Random-access writer across either a single .img file OR a directory of .img shards.
 * Pre-fills the entire container with CSPRNG noise sequentially, then allows O(1)-RAM
 * random-offset writes for scattered encrypted blocks.
 */
export class ShardRandomWriter {
  constructor(segments, totalSize, isDirectory) {
    this.segments = segments; // [{ path, offset, size, fh }]
    this.totalSize = totalSize;
    this.isDirectory = isDirectory;
  }

  static async create(outputPath, totalSize, shardSize = null) {
    const resolved = path.resolve(outputPath);
    const segments = [];
    const chunkSize = 2 * 1024 * 1024;
    const noiseBuf = Buffer.alloc(chunkSize);

    if (shardSize != null) {
      if (shardSize < 65536) {
        throw new Error('shardSize must be at least 64 KiB (65536 bytes)');
      }
      await fsp.mkdir(resolved, { recursive: true });
      const existing = await fsp.readdir(resolved, { withFileTypes: true });
      for (const e of existing) {
        if (e.isFile() && /^\d+\.img$/i.test(e.name)) {
          await fsp.unlink(path.join(resolved, e.name));
        }
      }
      const shardCount = Math.ceil(totalSize / shardSize);
      const digits = Math.max(4, String(shardCount).length);
      let offset = 0;
      try {
        for (let i = 0; i < shardCount; i++) {
          const segSize = Math.min(shardSize, totalSize - offset);
          const fp = path.join(resolved, shardFileName(i, digits));
          const fh = await fsp.open(fp, 'w+');
          let written = 0;
          while (written < segSize) {
            const take = Math.min(chunkSize, segSize - written);
            crypto.randomFillSync(noiseBuf, 0, take);
            await fh.write(noiseBuf, 0, take, written);
            written += take;
          }
          segments.push({ path: fp, offset, size: segSize, fh });
          offset += segSize;
        }
      } catch (err) {
        for (const seg of segments) await seg.fh.close().catch(() => {});
        throw err;
      }
      return new ShardRandomWriter(segments, totalSize, true);
    }

    await fsp.mkdir(path.dirname(resolved), { recursive: true });
    const fh = await fsp.open(resolved, 'w+');
    try {
      let written = 0;
      while (written < totalSize) {
        const take = Math.min(chunkSize, totalSize - written);
        crypto.randomFillSync(noiseBuf, 0, take);
        await fh.write(noiseBuf, 0, take, written);
        written += take;
      }
    } catch (err) {
      await fh.close().catch(() => {});
      throw err;
    }
    return new ShardRandomWriter([{ path: resolved, offset: 0, size: totalSize, fh }], totalSize, false);
  }

  get shardFiles() {
    return this.segments.map((s) => s.path);
  }

  _findSegmentIndex(virtualOffset) {
    let lo = 0;
    let hi = this.segments.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      const seg = this.segments[mid];
      if (virtualOffset < seg.offset) hi = mid - 1;
      else if (virtualOffset >= seg.offset + seg.size) lo = mid + 1;
      else return mid;
    }
    return -1;
  }

  async writeAt(virtualOffset, buf) {
    if (buf.length === 0) return;
    if (virtualOffset < 0 || virtualOffset + buf.length > this.totalSize) {
      throw new Error(`Write out of bounds: offset=${virtualOffset}, len=${buf.length}, total=${this.totalSize}`);
    }
    let remaining = buf.length;
    let srcOff = 0;
    let curOff = virtualOffset;
    let segIdx = this._findSegmentIndex(curOff);

    while (remaining > 0) {
      const seg = this.segments[segIdx];
      const localOff = curOff - seg.offset;
      const toWrite = Math.min(remaining, seg.size - localOff);
      let wrote = 0;
      while (wrote < toWrite) {
        const { bytesWritten } = await seg.fh.write(buf, srcOff + wrote, toWrite - wrote, localOff + wrote);
        wrote += bytesWritten;
      }
      remaining -= toWrite;
      srcOff += toWrite;
      curOff += toWrite;
      segIdx++;
    }
  }

  async close() {
    for (const seg of this.segments) {
      await seg.fh.close().catch(() => {});
    }
  }
}

/**
 * Losslessly split a single .img (or re-shard an existing shard directory) into a directory of shards.
 * Zero re-encryption needed — shards are an exact linear byte partition of the container.
 */
export async function splitContainer({ inputPath, outputDir, shardSize, padLastShard = false }) {
  if (!shardSize || shardSize < 65536) {
    throw new Error('shardSize must be at least 64 KiB');
  }
  const reader = await ShardReader.open(inputPath);
  const shardCountEstimate = Math.ceil(reader.totalSize / shardSize);
  const digits = Math.max(4, String(shardCountEstimate).length);
  const writer = new ShardWriter(outputDir, shardSize, digits);
  await writer.init();

  try {
    const chunkSize = 4 * 1024 * 1024;
    let offset = 0;
    while (offset < reader.totalSize) {
      const len = Math.min(chunkSize, reader.totalSize - offset);
      const buf = await reader.readAt(offset, len);
      await writer.write(buf);
      offset += len;
    }
    if (padLastShard && writer._shardWritten > 0 && writer._shardWritten < shardSize) {
      let rem = shardSize - writer._shardWritten;
      while (rem > 0) {
        const n = Math.min(rem, chunkSize);
        await writer.write(crypto.randomBytes(n));
        rem -= n;
      }
    }
  } finally {
    await writer.close();
    await reader.close();
  }

  return {
    outputDir: path.resolve(outputDir),
    shardSize,
    shardCount: writer.files.length,
    totalSize: writer.written,
    shards: writer.files,
  };
}

/**
 * Losslessly join a directory of .img shards into a single monolithic .img file.
 */
export async function joinContainer({ inputDir, outputPath }) {
  const reader = await ShardReader.open(inputDir);
  const writer = new ShardWriter(outputPath, null);
  await writer.init();

  try {
    const chunkSize = 4 * 1024 * 1024;
    let offset = 0;
    while (offset < reader.totalSize) {
      const len = Math.min(chunkSize, reader.totalSize - offset);
      const buf = await reader.readAt(offset, len);
      await writer.write(buf);
      offset += len;
    }
  } finally {
    await writer.close();
    await reader.close();
  }

  return {
    outputPath: path.resolve(outputPath),
    shardCount: reader.shardCount,
    totalSize: writer.written,
  };
}
