import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

export const ARCHIVE_MAGIC = Buffer.from('MFS1', 'ascii');

/**
 * Validate and normalize a relative archive path to prevent zip-slip / path traversal.
 */
export function sanitizeArchivePath(rawPath) {
  if (typeof rawPath !== 'string' || rawPath.length === 0) {
    throw new Error('Archive entry has empty path');
  }
  if (rawPath.includes('\0')) {
    throw new Error(`Archive entry contains null byte: ${rawPath}`);
  }
  const normalized = rawPath.replace(/\\/g, '/');
  if (normalized.startsWith('/') || /^[a-zA-Z]:/.test(normalized)) {
    throw new Error(`Absolute path forbidden in archive: ${rawPath}`);
  }
  const parts = normalized.split('/').filter((p) => p.length > 0 && p !== '.');
  if (parts.length === 0) {
    throw new Error(`Invalid archive path: ${rawPath}`);
  }
  for (const part of parts) {
    if (part === '..') {
      throw new Error(`Path traversal forbidden in archive: ${rawPath}`);
    }
  }
  return parts.join('/');
}

/**
 * Recursively collect files from an input path (single file or directory).
 * Returns [{ relPath, absPath, size, mtimeMs, mode }] sorted deterministically.
 */
export function collectInputFiles(inputPath) {
  const resolved = path.resolve(inputPath);
  const stat = fs.lstatSync(resolved);

  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing to pack symlink: ${resolved}`);
  }

  if (stat.isFile()) {
    return [
      {
        relPath: sanitizeArchivePath(path.basename(resolved)),
        absPath: resolved,
        size: stat.size,
        mtimeMs: Math.floor(stat.mtimeMs),
        mode: stat.mode & 0o777,
      },
    ];
  }

  if (!stat.isDirectory()) {
    throw new Error(`Unsupported input path type: ${resolved}`);
  }

  const files = [];
  function walk(dir, relPrefix) {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      if (entry.name === '.DS_Store') continue;
      const full = path.join(dir, entry.name);
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      if (entry.isSymbolicLink()) {
        throw new Error(`Refusing to pack symlink inside directory: ${full}`);
      }
      if (entry.isDirectory()) {
        walk(full, rel);
      } else if (entry.isFile()) {
        const st = fs.statSync(full);
        files.push({
          relPath: sanitizeArchivePath(rel),
          absPath: full,
          size: st.size,
          mtimeMs: Math.floor(st.mtimeMs),
          mode: st.mode & 0o777,
        });
      }
    }
  }
  walk(resolved, '');
  return files;
}

/**
 * Stream-pack an array of file descriptors into an MFS1 byte stream (optionally gzipped),
 * invoking onChunk(Buffer) with encoded data.
 * Uses constant memory regardless of file size.
 */
export async function packFilesToStream(files, { compress = true } = {}) {
  const hash = crypto.createHash('sha256');
  const chunks = [];
  let totalBytes = 0;

  let sink;
  let gzipStream = null;
  let donePromise = null;

  if (compress) {
    gzipStream = zlib.createGzip({ level: 6 });
    donePromise = new Promise((resolve, reject) => {
      gzipStream.on('data', (c) => {
        chunks.push(c);
        totalBytes += c.length;
      });
      gzipStream.on('end', resolve);
      gzipStream.on('error', reject);
    });
    sink = async (buf) => {
      if (!gzipStream.write(buf)) {
        await new Promise((r) => gzipStream.once('drain', r));
      }
    };
  } else {
    sink = async (buf) => {
      chunks.push(buf);
      totalBytes += buf.length;
    };
  }

  async function writeRaw(buf) {
    hash.update(buf);
    await sink(buf);
  }

  const header = Buffer.alloc(8);
  ARCHIVE_MAGIC.copy(header, 0);
  header.writeUInt32BE(files.length >>> 0, 4);
  await writeRaw(header);

  for (const file of files) {
    const pathBuf = Buffer.from(sanitizeArchivePath(file.relPath), 'utf8');
    if (pathBuf.length > 65535) {
      throw new Error(`Path too long: ${file.relPath}`);
    }
    const meta = Buffer.alloc(2 + pathBuf.length + 8 + 8 + 4);
    let off = 0;
    meta.writeUInt16BE(pathBuf.length, off);
    off += 2;
    pathBuf.copy(meta, off);
    off += pathBuf.length;
    meta.writeBigUInt64BE(BigInt(file.size), off);
    off += 8;
    meta.writeBigUInt64BE(BigInt(file.mtimeMs ?? 0), off);
    off += 8;
    meta.writeUInt32BE((file.mode ?? 0o644) & 0o777, off);
    await writeRaw(meta);

    if (file.data !== undefined) {
      const dataBuf = Buffer.isBuffer(file.data) ? file.data : Buffer.from(file.data);
      if (dataBuf.length !== file.size) {
        throw new Error(`Size mismatch for in-memory entry ${file.relPath}`);
      }
      await writeRaw(dataBuf);
    } else {
      const readStream = fs.createReadStream(file.absPath, { highWaterMark: 256 * 1024 });
      let written = 0;
      for await (const chunk of readStream) {
        written += chunk.length;
        await writeRaw(chunk);
      }
      if (written !== file.size) {
        throw new Error(`File changed while packing: ${file.absPath}`);
      }
    }
  }

  const digest = hash.digest();
  await sink(digest);

  if (gzipStream) {
    gzipStream.end();
    await donePromise;
  }

  return Buffer.concat(chunks, totalBytes);
}

/**
 * Streaming MFS1 archive parser that consumes an async iterable of Buffer chunks
 * (raw or gzip-compressed). Calls onFile(meta, readBytesAsync) or extracts to outputDir.
 */
export async function parseArchiveStream(chunkIterable, { compressed = true, onEntry } = {}) {
  let source = chunkIterable;
  if (compressed) {
    const gunzip = zlib.createGunzip();
    const feedPromise = (async () => {
      try {
        for await (const c of chunkIterable) {
          if (!gunzip.write(c)) {
            await new Promise((r) => gunzip.once('drain', r));
          }
        }
        gunzip.end();
      } catch (err) {
        gunzip.destroy(err);
      }
    })();
    // Prevent unhandled rejection; gunzip error will surface in consumer
    feedPromise.catch(() => {});
    source = gunzip;
  }

  const iter = source[Symbol.asyncIterator]();
  let stash = Buffer.alloc(0);
  let eof = false;
  const hash = crypto.createHash('sha256');

  async function ensure(n) {
    while (stash.length < n && !eof) {
      const { value, done } = await iter.next();
      if (done) {
        eof = true;
      } else if (value && value.length > 0) {
        stash = stash.length === 0 ? Buffer.from(value) : Buffer.concat([stash, value]);
      }
    }
    if (stash.length < n) {
      throw new Error('Unexpected end of archive stream');
    }
  }

  async function readExact(n, updateHash = true) {
    if (n === 0) return Buffer.alloc(0);
    await ensure(n);
    const out = stash.subarray(0, n);
    stash = stash.subarray(n);
    if (updateHash) hash.update(out);
    return out;
  }

  async function pipeBytes(byteCount, writeFn) {
    let remaining = byteCount;
    while (remaining > 0) {
      if (stash.length === 0) {
        const { value, done } = await iter.next();
        if (done) {
          throw new Error('Unexpected end of archive file data');
        }
        if (!value || value.length === 0) continue;
        stash = Buffer.from(value);
      }
      const take = Math.min(remaining, stash.length);
      const slice = stash.subarray(0, take);
      stash = stash.subarray(take);
      hash.update(slice);
      if (writeFn) {
        await writeFn(slice);
      }
      remaining -= take;
    }
  }

  const header = await readExact(8);
  if (!header.subarray(0, 4).equals(ARCHIVE_MAGIC)) {
    throw new Error('Invalid MFS1 archive magic');
  }
  const fileCount = header.readUInt32BE(4);
  const entries = [];

  for (let i = 0; i < fileCount; i++) {
    const pathLenBuf = await readExact(2);
    const pathLen = pathLenBuf.readUInt16BE(0);
    const pathBuf = await readExact(pathLen);
    const relPath = sanitizeArchivePath(pathBuf.toString('utf8'));
    const metaBuf = await readExact(20);
    const size = Number(metaBuf.readBigUInt64BE(0));
    const mtimeMs = Number(metaBuf.readBigUInt64BE(8));
    const mode = metaBuf.readUInt32BE(16) & 0o777;

    const meta = { path: relPath, size, mtimeMs, mode };
    entries.push(meta);

    if (onEntry) {
      await onEntry(meta, (writeFn) => pipeBytes(size, writeFn));
    } else {
      await pipeBytes(size, null);
    }
  }

  const expectedDigest = await readExact(32, false);
  const actualDigest = hash.digest();
  if (!crypto.timingSafeEqual(expectedDigest, actualDigest)) {
    throw new Error('Archive integrity check failed (SHA-256 mismatch)');
  }

  return entries;
}
