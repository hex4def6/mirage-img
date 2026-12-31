import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';

/**
 * Standard BitTorrent bencode serializer.
 */
export function bencode(value) {
  if (typeof value === 'number' || typeof value === 'bigint') {
    return Buffer.from(`i${value}e`, 'ascii');
  }
  if (Buffer.isBuffer(value)) {
    return Buffer.concat([Buffer.from(`${value.length}:`, 'ascii'), value]);
  }
  if (typeof value === 'string') {
    const buf = Buffer.from(value, 'utf8');
    return Buffer.concat([Buffer.from(`${buf.length}:`, 'ascii'), buf]);
  }
  if (Array.isArray(value)) {
    return Buffer.concat([Buffer.from('l', 'ascii'), ...value.map(bencode), Buffer.from('e', 'ascii')]);
  }
  if (value && typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));
    const parts = [Buffer.from('d', 'ascii')];
    for (const k of keys) {
      parts.push(bencode(k));
      parts.push(bencode(value[k]));
    }
    parts.push(Buffer.from('e', 'ascii'));
    return Buffer.concat(parts);
  }
  throw new Error(`Cannot bencode value of type ${typeof value}`);
}

/**
 * Choose a BitTorrent-standard power-of-two piece length aligned with 64 KiB Mirage blocks.
 */
export function choosePieceLength(totalBytes) {
  // Aim for ~500-2000 pieces, minimum 256 KiB, maximum 16 MiB
  let pieceLen = 256 * 1024;
  while (totalBytes / pieceLen > 1500 && pieceLen < 16 * 1024 * 1024) {
    pieceLen *= 2;
  }
  return pieceLen;
}

async function collectTorrentFiles(targetPath) {
  const resolved = path.resolve(targetPath);
  const stat = await fsp.stat(resolved);
  if (stat.isFile()) {
    return {
      isMultiFile: false,
      name: path.basename(resolved),
      totalBytes: stat.size,
      files: [{ absPath: resolved, relParts: [path.basename(resolved)], length: stat.size }],
    };
  }
  if (!stat.isDirectory()) {
    throw new Error(`Unsupported torrent target: ${resolved}`);
  }

  const files = [];
  let totalBytes = 0;
  async function walk(dir, relParts) {
    const entries = await fsp.readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }));
    for (const e of entries) {
      if (e.name === '.DS_Store' || e.name.endsWith('.torrent')) continue;
      const full = path.join(dir, e.name);
      const nextParts = [...relParts, e.name];
      if (e.isDirectory()) {
        await walk(full, nextParts);
      } else if (e.isFile()) {
        const st = await fsp.stat(full);
        files.push({ absPath: full, relParts: nextParts, length: st.size });
        totalBytes += st.size;
      }
    }
  }
  await walk(resolved, []);
  if (files.length === 0) {
    throw new Error(`No files found in directory for torrent: ${resolved}`);
  }
  return {
    isMultiFile: true,
    name: path.basename(resolved),
    totalBytes,
    files,
  };
}

/**
 * Create a standard BitTorrent v1 `.torrent` file and magnet URI for either a single `.img`
 * file OR a directory of `.img` shards (optionally bundled with `unlock.html`).
 */
export async function createTorrent({
  targetPath,
  outputPath = null,
  name = null,
  pieceLength = null,
  trackers = [],
  webSeeds = [],
  comment = '',
  isPrivate = false,
}) {
  const collected = await collectTorrentFiles(targetPath);
  const torrentName = name || collected.name;
  const effPieceLen = pieceLength || choosePieceLength(collected.totalBytes);

  // Stream SHA-1 piece hashes across all files in O(1) RAM
  const pieceHashes = [];
  let pieceHash = crypto.createHash('sha1');
  let pieceFill = 0;

  for (const file of collected.files) {
    const rs = fs.createReadStream(file.absPath, { highWaterMark: 512 * 1024 });
    for await (const chunk of rs) {
      let off = 0;
      while (off < chunk.length) {
        const take = Math.min(effPieceLen - pieceFill, chunk.length - off);
        pieceHash.update(chunk.subarray(off, off + take));
        pieceFill += take;
        off += take;
        if (pieceFill === effPieceLen) {
          pieceHashes.push(pieceHash.digest());
          pieceHash = crypto.createHash('sha1');
          pieceFill = 0;
        }
      }
    }
  }
  if (pieceFill > 0) {
    pieceHashes.push(pieceHash.digest());
  }

  const info = {
    name: torrentName,
    'piece length': effPieceLen,
    pieces: Buffer.concat(pieceHashes),
  };
  if (isPrivate) {
    info.private = 1;
  }
  if (collected.isMultiFile) {
    info.files = collected.files.map((f) => ({
      length: f.length,
      path: f.relParts,
    }));
  } else {
    info.length = collected.totalBytes;
  }

  const infoBytes = bencode(info);
  const infoHash = crypto.createHash('sha1').update(infoBytes).digest('hex');

  const meta = {
    'created by': 'mirage-img/1.0',
    'creation date': Math.floor(Date.now() / 1000),
    info,
  };
  if (comment) meta.comment = comment;
  if (trackers.length > 0) {
    meta.announce = trackers[0];
    meta['announce-list'] = trackers.map((t) => [t]);
  }
  if (webSeeds.length > 0) {
    meta['url-list'] = webSeeds.length === 1 ? webSeeds[0] : webSeeds;
  }

  const torrentBuf = bencode(meta);
  const outPath = path.resolve(outputPath || `${path.resolve(targetPath)}.torrent`);
  await fsp.mkdir(path.dirname(outPath), { recursive: true });
  await fsp.writeFile(outPath, torrentBuf);

  const magnetParams = [`xt=urn:btih:${infoHash}`, `dn=${encodeURIComponent(torrentName)}`];
  for (const tr of trackers) {
    magnetParams.push(`tr=${encodeURIComponent(tr)}`);
  }
  for (const ws of webSeeds) {
    magnetParams.push(`ws=${encodeURIComponent(ws)}`);
  }
  const magnetUri = `magnet:?${magnetParams.join('&')}`;

  return {
    torrentPath: outPath,
    name: torrentName,
    infoHash,
    magnetUri,
    pieceLength: effPieceLen,
    pieceCount: pieceHashes.length,
    totalBytes: collected.totalBytes,
    fileCount: collected.files.length,
  };
}
