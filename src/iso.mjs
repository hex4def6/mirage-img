import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { sanitizeArchivePath } from './archive.mjs';

export const SECTOR_SIZE = 2048;

// ---------------------------------------------------------------------------
// Low-level ISO 9660 helpers
// ---------------------------------------------------------------------------

function writeBoth16(buf, offset, val) {
  buf.writeUInt16LE(val & 0xffff, offset);
  buf.writeUInt16BE(val & 0xffff, offset + 2);
}

function writeBoth32(buf, offset, val) {
  const u = val >>> 0;
  buf.writeUInt32LE(u, offset);
  buf.writeUInt32BE(u, offset + 4);
}

function padAscii(str, len) {
  const b = Buffer.alloc(len, 0x20);
  const src = Buffer.from(str, 'ascii');
  src.copy(b, 0, 0, Math.min(src.length, len));
  return b;
}

function padUcs2BE(str, byteLen) {
  const b = Buffer.alloc(byteLen);
  for (let i = 0; i < byteLen; i += 2) {
    b[i] = 0x00;
    b[i + 1] = 0x20; // UCS-2 space
  }
  const encoded = encodeUcs2BE(str, Math.floor(byteLen / 2));
  encoded.copy(b, 0, 0, Math.min(encoded.length, byteLen));
  return b;
}

function encodeUcs2BE(str, maxCodeUnits = 64, { allowVersionSuffix = false } = {}) {
  const units = [];
  for (let i = 0; i < str.length && units.length < maxCodeUnits; i++) {
    const code = str.charCodeAt(i);
    // Replace characters invalid in Joliet (* / : ; ? \)
    if (
      code < 0x20 ||
      code === 0x2a ||
      code === 0x2f ||
      code === 0x3a ||
      (code === 0x3b && !allowVersionSuffix) ||
      code === 0x3f ||
      code === 0x5c
    ) {
      units.push(0x5f); // '_'
    } else {
      units.push(code);
    }
  }
  const buf = Buffer.alloc(units.length * 2);
  for (let i = 0; i < units.length; i++) {
    buf.writeUInt16BE(units[i], i * 2);
  }
  return buf;
}

function decodeUcs2BE(buf) {
  let out = '';
  for (let i = 0; i + 1 < buf.length; i += 2) {
    out += String.fromCharCode(buf.readUInt16BE(i));
  }
  return out;
}

function formatLongDate(date) {
  const d = date instanceof Date ? date : new Date(date || Date.now());
  const yyyy = String(d.getUTCFullYear()).padStart(4, '0');
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(d.getUTCDate()).padStart(2, '0');
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mi = String(d.getUTCMinutes()).padStart(2, '0');
  const ss = String(d.getUTCSeconds()).padStart(2, '0');
  const cs = String(Math.floor(d.getUTCMilliseconds() / 10)).padStart(2, '0');
  const buf = Buffer.alloc(17);
  buf.write(`${yyyy}${mm}${dd}${hh}${mi}${ss}${cs}`, 0, 16, 'ascii');
  buf.writeInt8(0, 16); // UTC
  return buf;
}

function formatShortDate(ms) {
  const d = new Date(ms || Date.now());
  const buf = Buffer.alloc(7);
  buf[0] = Math.max(0, Math.min(255, d.getUTCFullYear() - 1900));
  buf[1] = d.getUTCMonth() + 1;
  buf[2] = d.getUTCDate();
  buf[3] = d.getUTCHours();
  buf[4] = d.getUTCMinutes();
  buf[5] = d.getUTCSeconds();
  buf.writeInt8(0, 6); // UTC
  return buf;
}

function parseShortDate(buf, offset) {
  const year = 1900 + buf[offset];
  const month = buf[offset + 1] - 1;
  const day = buf[offset + 2];
  const hour = buf[offset + 3];
  const min = buf[offset + 4];
  const sec = buf[offset + 5];
  const tzQuarters = buf.readInt8(offset + 6);
  return Date.UTC(year, month, day, hour, min, sec) - tzQuarters * 15 * 60 * 1000;
}

function sanitizeIsoVolumeLabel(label) {
  const clean = String(label || 'MIRAGE')
    .toUpperCase()
    .replace(/[^A-Z0-9_]/g, '_')
    .slice(0, 32);
  return clean || 'MIRAGE';
}

function makeShortIsoName(name, isDir, usedNames) {
  const upper = name.toUpperCase();
  let base;
  let ext = '';
  if (!isDir) {
    const dot = upper.lastIndexOf('.');
    if (dot > 0) {
      base = upper.slice(0, dot);
      ext = upper.slice(dot + 1);
    } else {
      base = upper;
    }
  } else {
    base = upper;
  }
  base = base.replace(/[^A-Z0-9_]/g, '_').slice(0, 8) || (isDir ? 'DIR' : 'FILE');
  ext = ext.replace(/[^A-Z0-9_]/g, '_').slice(0, 3);

  let candidate = isDir ? base : ext ? `${base}.${ext};1` : `${base}.;1`;
  let counter = 1;
  while (usedNames.has(candidate)) {
    const suffix = `_${counter++}`;
    const trimmed = base.slice(0, Math.max(1, 8 - suffix.length)) + suffix;
    candidate = isDir ? trimmed : ext ? `${trimmed}.${ext};1` : `${trimmed}.;1`;
  }
  usedNames.add(candidate);
  return candidate;
}

function makeJolietName(name, isDir, usedNames) {
  // Joliet max is 64 UTF-16 code units including ';1' for files
  const maxBase = isDir ? 64 : 62;
  let clean = name.replace(/[\x00-\x1f*/:;?\\]/g, '_');
  if (clean.length > maxBase) {
    if (!isDir) {
      const dot = clean.lastIndexOf('.');
      if (dot > 0 && clean.length - dot <= 12) {
        const ext = clean.slice(dot);
        clean = clean.slice(0, maxBase - ext.length) + ext;
      } else {
        clean = clean.slice(0, maxBase);
      }
    } else {
      clean = clean.slice(0, maxBase);
    }
  }
  let candidate = isDir ? clean : `${clean};1`;
  let counter = 1;
  while (usedNames.has(candidate.toLowerCase())) {
    const suffix = `_${counter++}`;
    const cut = clean.slice(0, Math.max(1, maxBase - suffix.length)) + suffix;
    candidate = isDir ? cut : `${cut};1`;
  }
  usedNames.add(candidate.toLowerCase());
  return candidate;
}

// ---------------------------------------------------------------------------
// Rock Ridge (SUSP 1.12 / RRIP 1.12) System Use Area builders
// ---------------------------------------------------------------------------

function buildSP() {
  return Buffer.from([0x53, 0x50, 7, 1, 0xbe, 0xef, 0]);
}

function buildER() {
  const id = Buffer.from('RRIP_1991A', 'ascii');
  const desc = Buffer.from('ROCK RIDGE INTERCHANGE PROTOCOL', 'ascii');
  const src = Buffer.from('IEEE P1282', 'ascii');
  const len = 8 + id.length + desc.length + src.length;
  const buf = Buffer.alloc(len);
  buf.write('ER', 0, 'ascii');
  buf[2] = len;
  buf[3] = 1;
  buf[4] = id.length;
  buf[5] = desc.length;
  buf[6] = src.length;
  buf[7] = 1;
  let off = 8;
  id.copy(buf, off);
  off += id.length;
  desc.copy(buf, off);
  off += desc.length;
  src.copy(buf, off);
  return buf;
}

function buildPX(mode, nlink, ino) {
  const buf = Buffer.alloc(44);
  buf.write('PX', 0, 'ascii');
  buf[2] = 44;
  buf[3] = 1;
  writeBoth32(buf, 4, mode);
  writeBoth32(buf, 12, nlink);
  writeBoth32(buf, 20, 0); // uid
  writeBoth32(buf, 28, 0); // gid
  writeBoth32(buf, 36, ino);
  return buf;
}

function buildTF(mtimeMs) {
  const buf = Buffer.alloc(12);
  buf.write('TF', 0, 'ascii');
  buf[2] = 12;
  buf[3] = 1;
  buf[4] = 0x02; // MODIFY timestamp, 7-byte short format
  formatShortDate(mtimeMs).copy(buf, 5);
  return buf;
}

function buildNM(utf8Name, maxBytes) {
  // Truncate UTF-8 cleanly if needed to stay within the 255-byte directory record limit
  let nameBuf = Buffer.from(utf8Name, 'utf8');
  if (nameBuf.length > maxBytes) {
    nameBuf = nameBuf.subarray(0, maxBytes);
  }
  const buf = Buffer.alloc(5 + nameBuf.length);
  buf.write('NM', 0, 'ascii');
  buf[2] = 5 + nameBuf.length;
  buf[3] = 1;
  buf[4] = 0; // flags: none
  nameBuf.copy(buf, 5);
  return buf;
}

function buildRR(hasNM) {
  const buf = Buffer.alloc(5);
  buf.write('RR', 0, 'ascii');
  buf[2] = 5;
  buf[3] = 1;
  buf[4] = 0x01 | (hasNM ? 0x08 : 0) | 0x80; // PX | (NM) | TF
  return buf;
}

function buildDirectoryRecord({ extentLba, dataLen, mtimeMs, flags, identifierBuf, systemUseBuf = Buffer.alloc(0) }) {
  const idLen = identifierBuf.length;
  const padAfterId = idLen % 2 === 0 ? 1 : 0;
  let totalLen = 33 + idLen + padAfterId + systemUseBuf.length;
  if (totalLen % 2 === 1) totalLen += 1;
  if (totalLen > 254) {
    throw new Error(`ISO directory record exceeds 254 bytes (${totalLen})`);
  }

  const rec = Buffer.alloc(totalLen, 0);
  rec[0] = totalLen;
  rec[1] = 0; // extended attribute record length
  writeBoth32(rec, 2, extentLba);
  writeBoth32(rec, 10, dataLen);
  formatShortDate(mtimeMs).copy(rec, 18);
  rec[25] = flags & 0xff;
  rec[26] = 0; // file unit size
  rec[27] = 0; // interleave gap size
  writeBoth16(rec, 28, 1); // volume sequence number
  rec[32] = idLen;
  identifierBuf.copy(rec, 33);
  if (systemUseBuf.length > 0) {
    systemUseBuf.copy(rec, 33 + idLen + padAfterId);
  }
  return rec;
}

function packRecordsIntoSectors(records) {
  const sectors = [];
  let cur = Buffer.alloc(SECTOR_SIZE, 0);
  let pos = 0;

  for (const rec of records) {
    if (pos + rec.length > SECTOR_SIZE) {
      sectors.push(cur);
      cur = Buffer.alloc(SECTOR_SIZE, 0);
      pos = 0;
    }
    rec.copy(cur, pos);
    pos += rec.length;
  }
  sectors.push(cur);
  return Buffer.concat(sectors);
}

function buildPathTable(dirs, { isJoliet, bigEndian }) {
  const parts = [];
  for (const dir of dirs) {
    let idBuf;
    if (dir.parentIndex === 1 && dir.index === 1) {
      idBuf = Buffer.from([0x00]);
    } else if (isJoliet) {
      idBuf = encodeUcs2BE(dir.jolietName, 64);
    } else {
      idBuf = Buffer.from(dir.isoName, 'ascii');
    }
    const recLen = 8 + idBuf.length + (idBuf.length % 2 === 1 ? 1 : 0);
    const rec = Buffer.alloc(recLen, 0);
    rec[0] = idBuf.length;
    rec[1] = 0;
    const lba = isJoliet ? dir.jolietLba : dir.primaryLba;
    if (bigEndian) {
      rec.writeUInt32BE(lba >>> 0, 2);
      rec.writeUInt16BE(dir.parentIndex, 6);
    } else {
      rec.writeUInt32LE(lba >>> 0, 2);
      rec.writeUInt16LE(dir.parentIndex, 6);
    }
    idBuf.copy(rec, 8);
    parts.push(rec);
  }
  return Buffer.concat(parts);
}

function buildVolumeDescriptor({
  type,
  label,
  totalSectors,
  pathTableSize,
  lTableLba,
  mTableLba,
  rootRecord,
  isJoliet,
  createdDate,
}) {
  const vd = Buffer.alloc(SECTOR_SIZE, 0);
  vd[0] = type;
  vd.write('CD001', 1, 'ascii');
  vd[6] = 1; // version

  const padText = isJoliet ? padUcs2BE : padAscii;
  const volId = isJoliet ? String(label || 'MIRAGE').slice(0, 16) : sanitizeIsoVolumeLabel(label);

  padText('MIRAGE', 32).copy(vd, 8); // System Identifier
  padText(volId, 32).copy(vd, 40); // Volume Identifier
  writeBoth32(vd, 80, totalSectors);

  if (isJoliet) {
    // Joliet UCS-2 Level 3 escape sequence: %/E
    vd[88] = 0x25;
    vd[89] = 0x2f;
    vd[90] = 0x45;
  }

  writeBoth16(vd, 120, 1); // Volume Set Size
  writeBoth16(vd, 124, 1); // Volume Sequence Number
  writeBoth16(vd, 128, SECTOR_SIZE); // Logical Block Size
  writeBoth32(vd, 132, pathTableSize);
  vd.writeUInt32LE(lTableLba >>> 0, 140);
  vd.writeUInt32BE(mTableLba >>> 0, 148);

  if (rootRecord.length !== 34) {
    throw new Error(`Root directory record in VD must be 34 bytes, got ${rootRecord.length}`);
  }
  rootRecord.copy(vd, 156);

  padText(volId, 128).copy(vd, 190); // Volume Set Identifier
  padText('MIRAGE', 128).copy(vd, 318); // Publisher Identifier
  padText('MIRAGE', 128).copy(vd, 446); // Data Preparer Identifier
  padText('MIRAGE-IMG', 128).copy(vd, 574); // Application Identifier

  const dateBuf = formatLongDate(createdDate);
  dateBuf.copy(vd, 813); // Creation Date
  dateBuf.copy(vd, 830); // Modification Date
  vd.fill(0x30, 847, 863); // Expiration (unspecified)
  vd[863] = 0;
  dateBuf.copy(vd, 864); // Effective Date
  vd[881] = 1; // File Structure Version
  return vd;
}

// ---------------------------------------------------------------------------
// ISO 9660 + Joliet + Rock Ridge Planner & Streaming Builder
// ---------------------------------------------------------------------------

/**
 * Plan an ISO 9660 + Joliet (Windows Unicode) + Rock Ridge (Linux/macOS POSIX) image
 * from a list of files: [{ relPath, absPath?, data?, size, mtimeMs, mode }].
 *
 * Returns { totalBytes, totalSectors, streamSectors() } where streamSectors() yields
 * sequential Buffer chunks forming the exact ISO image without loading file bodies into RAM.
 */
export function planIsoImage(files, { label = 'MIRAGE' } = {}) {
  const createdDate = new Date();
  const createdMs = createdDate.getTime();
  let nextIno = 2;

  const root = {
    name: '',
    isDir: true,
    ino: 1,
    mtimeMs: createdMs,
    mode: 0o040555,
    children: new Map(),
    parent: null,
  };

  for (const f of files) {
    const clean = sanitizeArchivePath(f.relPath);
    const parts = clean.split('/');
    let cur = root;
    for (let i = 0; i < parts.length - 1; i++) {
      const dirName = parts[i];
      let child = cur.children.get(dirName);
      if (!child) {
        child = {
          name: dirName,
          isDir: true,
          ino: nextIno++,
          mtimeMs: f.mtimeMs || createdMs,
          mode: 0o040555,
          children: new Map(),
          parent: cur,
        };
        cur.children.set(dirName, child);
      } else if (!child.isDir) {
        throw new Error(`Path conflict: "${dirName}" is both a file and a directory`);
      }
      cur = child;
    }
    const fileName = parts[parts.length - 1];
    if (cur.children.has(fileName)) {
      throw new Error(`Duplicate file path in volume: ${clean}`);
    }
    const perm = (f.mode ?? 0o644) & 0o777;
    cur.children.set(fileName, {
      name: fileName,
      isDir: false,
      ino: nextIno++,
      size: f.size,
      mtimeMs: f.mtimeMs || createdMs,
      mode: 0o100000 | perm,
      absPath: f.absPath,
      data: f.data,
      stream: f.stream,
      parent: cur,
      extentLba: 0,
    });
  }

  // Breadth-first directory list (required by ISO 9660 path tables)
  const dirs = [];
  const queue = [root];
  root.index = 1;
  root.parentIndex = 1;
  while (queue.length > 0) {
    const dir = queue.shift();
    dirs.push(dir);

    const usedIso = new Set();
    const usedJoliet = new Set();
    const sortedEntries = Array.from(dir.children.values()).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    );
    dir.entries = sortedEntries;

    for (const entry of sortedEntries) {
      entry.isoName = makeShortIsoName(entry.name, entry.isDir, usedIso);
      entry.jolietName = makeJolietName(entry.name, entry.isDir, usedJoliet);
      if (entry.isDir) {
        entry.parentIndex = dir.index;
        entry.index = dirs.length + queue.length + 1;
        queue.push(entry);
      }
    }
  }

  // Helper to build directory sector buffers once LBAs are known (or for sizing pass with dummy LBAs)
  function buildPrimaryDirBuffer(dir, isRoot) {
    const recs = [];
    const childDirs = dir.entries.filter((e) => e.isDir).length;
    const nlink = 2 + childDirs;

    const dotSU = isRoot
      ? Buffer.concat([buildSP(), buildRR(false), buildPX(dir.mode, nlink, dir.ino), buildTF(dir.mtimeMs), buildER()])
      : Buffer.concat([buildRR(false), buildPX(dir.mode, nlink, dir.ino), buildTF(dir.mtimeMs)]);
    recs.push(
      buildDirectoryRecord({
        extentLba: dir.primaryLba || 0,
        dataLen: dir.primarySize || SECTOR_SIZE,
        mtimeMs: dir.mtimeMs,
        flags: 0x02,
        identifierBuf: Buffer.from([0x00]),
        systemUseBuf: dotSU,
      }),
    );

    const parent = dir.parent || dir;
    const parentNlink = 2 + parent.entries.filter((e) => e.isDir).length;
    const dotDotSU = Buffer.concat([
      buildRR(false),
      buildPX(parent.mode, parentNlink, parent.ino),
      buildTF(parent.mtimeMs),
    ]);
    recs.push(
      buildDirectoryRecord({
        extentLba: parent.primaryLba || 0,
        dataLen: parent.primarySize || SECTOR_SIZE,
        mtimeMs: parent.mtimeMs,
        flags: 0x02,
        identifierBuf: Buffer.from([0x01]),
        systemUseBuf: dotDotSU,
      }),
    );

    const sortedIso = [...dir.entries].sort((a, b) =>
      a.isoName < b.isoName ? -1 : a.isoName > b.isoName ? 1 : 0,
    );
    for (const entry of sortedIso) {
      const idBuf = Buffer.from(entry.isoName, 'ascii');
      const padAfterId = idBuf.length % 2 === 0 ? 1 : 0;
      const fixedSU = Buffer.concat([
        buildRR(true),
        buildPX(entry.mode, entry.isDir ? 2 + entry.entries.filter((e) => e.isDir).length : 1, entry.ino),
        buildTF(entry.mtimeMs),
      ]);
      const maxNmBytes = Math.max(1, 254 - (33 + idBuf.length + padAfterId + fixedSU.length + 5 + 1));
      const su = Buffer.concat([fixedSU, buildNM(entry.name, maxNmBytes)]);

      if (entry.isDir) {
        recs.push(
          buildDirectoryRecord({
            extentLba: entry.primaryLba || 0,
            dataLen: entry.primarySize || SECTOR_SIZE,
            mtimeMs: entry.mtimeMs,
            flags: 0x02,
            identifierBuf: idBuf,
            systemUseBuf: su,
          }),
        );
      } else {
        // ISO 9660 Level 3 multi-extent support for files >= 4 GiB
        const maxExtent = 0xfffff800; // 4 GiB - 2048 (sector-aligned)
        let rem = entry.size;
        let extLba = entry.extentLba || 0;
        do {
          const chunk = Math.min(rem, maxExtent);
          rem -= chunk;
          const flags = rem > 0 ? 0x80 : 0x00;
          recs.push(
            buildDirectoryRecord({
              extentLba: extLba,
              dataLen: chunk,
              mtimeMs: entry.mtimeMs,
              flags,
              identifierBuf: idBuf,
              systemUseBuf: su,
            }),
          );
          extLba += Math.ceil(chunk / SECTOR_SIZE);
        } while (rem > 0);
      }
    }
    return packRecordsIntoSectors(recs);
  }

  function buildJolietDirBuffer(dir) {
    const recs = [];
    recs.push(
      buildDirectoryRecord({
        extentLba: dir.jolietLba || 0,
        dataLen: dir.jolietSize || SECTOR_SIZE,
        mtimeMs: dir.mtimeMs,
        flags: 0x02,
        identifierBuf: Buffer.from([0x00]),
      }),
    );
    const parent = dir.parent || dir;
    recs.push(
      buildDirectoryRecord({
        extentLba: parent.jolietLba || 0,
        dataLen: parent.jolietSize || SECTOR_SIZE,
        mtimeMs: parent.mtimeMs,
        flags: 0x02,
        identifierBuf: Buffer.from([0x01]),
      }),
    );

    const sortedJoliet = [...dir.entries]
      .map((entry) => ({
        entry,
        idBuf: encodeUcs2BE(entry.jolietName, 64, { allowVersionSuffix: !entry.isDir }),
      }))
      .sort((a, b) => Buffer.compare(a.idBuf, b.idBuf));

    for (const { entry, idBuf } of sortedJoliet) {
      if (entry.isDir) {
        recs.push(
          buildDirectoryRecord({
            extentLba: entry.jolietLba || 0,
            dataLen: entry.jolietSize || SECTOR_SIZE,
            mtimeMs: entry.mtimeMs,
            flags: 0x02,
            identifierBuf: idBuf,
          }),
        );
      } else {
        const maxExtent = 0xfffff800;
        let rem = entry.size;
        let extLba = entry.extentLba || 0;
        do {
          const chunk = Math.min(rem, maxExtent);
          rem -= chunk;
          const flags = rem > 0 ? 0x80 : 0x00;
          recs.push(
            buildDirectoryRecord({
              extentLba: extLba,
              dataLen: chunk,
              mtimeMs: entry.mtimeMs,
              flags,
              identifierBuf: idBuf,
            }),
          );
          extLba += Math.ceil(chunk / SECTOR_SIZE);
        } while (rem > 0);
      }
    }
    return packRecordsIntoSectors(recs);
  }

  // Pass 1: Size all directory tables and path tables
  for (const dir of dirs) {
    dir.primarySize = buildPrimaryDirBuffer(dir, dir === root).length;
    dir.jolietSize = buildJolietDirBuffer(dir).length;
  }

  // Sectors 0..15: System Area
  // Sector 16: PVD
  // Sector 17: SVD (Joliet)
  // Sector 18: Terminator
  let nextLba = 19;

  // Path tables (Primary L, Primary M, Joliet L, Joliet M)
  const samplePrimPT = buildPathTable(dirs, { isJoliet: false, bigEndian: false });
  const primPTSize = samplePrimPT.length;
  const primPTSectors = Math.max(1, Math.ceil(primPTSize / SECTOR_SIZE));
  const primLTableLba = nextLba;
  nextLba += primPTSectors;
  const primMTableLba = nextLba;
  nextLba += primPTSectors;

  const sampleJolietPT = buildPathTable(dirs, { isJoliet: true, bigEndian: false });
  const jolietPTSize = sampleJolietPT.length;
  const jolietPTSectors = Math.max(1, Math.ceil(jolietPTSize / SECTOR_SIZE));
  const jolietLTableLba = nextLba;
  nextLba += jolietPTSectors;
  const jolietMTableLba = nextLba;
  nextLba += jolietPTSectors;

  // Assign Primary & Joliet directory LBAs
  for (const dir of dirs) {
    dir.primaryLba = nextLba;
    nextLba += dir.primarySize / SECTOR_SIZE;
  }
  for (const dir of dirs) {
    dir.jolietLba = nextLba;
    nextLba += dir.jolietSize / SECTOR_SIZE;
  }

  // Assign File Data Extent LBAs
  const orderedFiles = [];
  for (const dir of dirs) {
    for (const entry of dir.entries) {
      if (!entry.isDir) {
        if (entry.size > 0) {
          entry.extentLba = nextLba;
          nextLba += Math.ceil(entry.size / SECTOR_SIZE);
        } else {
          entry.extentLba = nextLba;
        }
        orderedFiles.push(entry);
      }
    }
  }

  const totalSectors = nextLba;
  const totalBytes = totalSectors * SECTOR_SIZE;

  // Pass 2: Materialize final metadata buffers with exact LBAs
  const primLTable = padToSectors(buildPathTable(dirs, { isJoliet: false, bigEndian: false }));
  const primMTable = padToSectors(buildPathTable(dirs, { isJoliet: false, bigEndian: true }));
  const jolietLTable = padToSectors(buildPathTable(dirs, { isJoliet: true, bigEndian: false }));
  const jolietMTable = padToSectors(buildPathTable(dirs, { isJoliet: true, bigEndian: true }));

  const primDirBufs = dirs.map((d) => buildPrimaryDirBuffer(d, d === root));
  const jolietDirBufs = dirs.map((d) => buildJolietDirBuffer(d));

  const rootPrimRec = buildDirectoryRecord({
    extentLba: root.primaryLba,
    dataLen: root.primarySize,
    mtimeMs: root.mtimeMs,
    flags: 0x02,
    identifierBuf: Buffer.from([0x00]),
  });
  const rootJolietRec = buildDirectoryRecord({
    extentLba: root.jolietLba,
    dataLen: root.jolietSize,
    mtimeMs: root.mtimeMs,
    flags: 0x02,
    identifierBuf: Buffer.from([0x00]),
  });

  const pvd = buildVolumeDescriptor({
    type: 1,
    label,
    totalSectors,
    pathTableSize: primPTSize,
    lTableLba: primLTableLba,
    mTableLba: primMTableLba,
    rootRecord: rootPrimRec,
    isJoliet: false,
    createdDate,
  });

  const svd = buildVolumeDescriptor({
    type: 2,
    label,
    totalSectors,
    pathTableSize: jolietPTSize,
    lTableLba: jolietLTableLba,
    mTableLba: jolietMTableLba,
    rootRecord: rootJolietRec,
    isJoliet: true,
    createdDate,
  });

  const terminator = Buffer.alloc(SECTOR_SIZE, 0);
  terminator[0] = 255;
  terminator.write('CD001', 1, 'ascii');
  terminator[6] = 1;

  async function* streamBytes() {
    // Sectors 0..15: System Area
    yield Buffer.alloc(16 * SECTOR_SIZE, 0);
    // Sectors 16..18: Volume Descriptors
    yield pvd;
    yield svd;
    yield terminator;
    // Path Tables
    yield primLTable;
    yield primMTable;
    yield jolietLTable;
    yield jolietMTable;
    // Directory Trees
    for (const buf of primDirBufs) yield buf;
    for (const buf of jolietDirBufs) yield buf;
    // File Data Extents
    for (const entry of orderedFiles) {
      if (entry.size === 0) continue;
      let written = 0;
      if (entry.data !== undefined) {
        const dataBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data);
        written = dataBuf.length;
        yield dataBuf;
      } else if (entry.stream) {
        for await (const chunk of entry.stream()) {
          written += chunk.length;
          yield chunk;
        }
      } else {
        const rs = fs.createReadStream(entry.absPath, { highWaterMark: 256 * 1024 });
        for await (const chunk of rs) {
          written += chunk.length;
          yield chunk;
        }
      }
      if (written !== entry.size) {
        throw new Error(`File size changed while building ISO: ${entry.name}`);
      }
      const rem = written % SECTOR_SIZE;
      if (rem !== 0) {
        yield Buffer.alloc(SECTOR_SIZE - rem, 0);
      }
    }
  }

  return {
    totalSectors,
    totalBytes,
    fileCount: orderedFiles.length,
    streamBytes,
  };
}

function padToSectors(buf) {
  const sectors = Math.max(1, Math.ceil(buf.length / SECTOR_SIZE));
  const padded = Buffer.alloc(sectors * SECTOR_SIZE, 0);
  buf.copy(padded, 0);
  return padded;
}

// ---------------------------------------------------------------------------
// Random-Access ISO 9660 + Joliet + Rock Ridge Reader
// Works over any async readRange(offset, length) source (including live encrypted shards!)
// ---------------------------------------------------------------------------

function parseSystemUse(suBuf) {
  let pos = 0;
  let nm = '';
  let mode = null;
  let mtimeMs = null;

  while (pos + 4 <= suBuf.length) {
    const sig = suBuf.toString('ascii', pos, pos + 2);
    const len = suBuf[pos + 2];
    if (len < 4 || pos + len > suBuf.length) break;

    if (sig === 'NM' && len >= 5) {
      nm += suBuf.subarray(pos + 5, pos + len).toString('utf8');
    } else if (sig === 'PX' && len >= 12) {
      mode = suBuf.readUInt32LE(pos + 4);
    } else if (sig === 'TF' && len >= 5) {
      const flags = suBuf[pos + 4];
      const isLong = (flags & 0x80) !== 0;
      const tsLen = isLong ? 17 : 7;
      let off = pos + 5;
      // bit 0 = creation, bit 1 = modify
      if (flags & 0x01) off += tsLen;
      if ((flags & 0x02) && !isLong && off + 7 <= pos + len) {
        mtimeMs = parseShortDate(suBuf, off);
      }
    }
    pos += len;
  }
  return { nm: nm || null, mode, mtimeMs };
}

function parseDirectoryBuffer(buf, { isJoliet }) {
  const entries = [];
  let offset = 0;

  while (offset < buf.length) {
    const recLen = buf[offset];
    if (recLen === 0) {
      // Advance to next sector boundary
      const nextSector = (Math.floor(offset / SECTOR_SIZE) + 1) * SECTOR_SIZE;
      if (nextSector <= offset) break;
      offset = nextSector;
      continue;
    }
    if (offset + recLen > buf.length) break;

    const extentLba = buf.readUInt32LE(offset + 2);
    const dataLen = buf.readUInt32LE(offset + 10);
    const mtimeMs = parseShortDate(buf, offset + 18);
    const flags = buf[offset + 25];
    const idLen = buf[offset + 32];
    const idBuf = buf.subarray(offset + 33, offset + 33 + idLen);

    // Skip '.' and '..'
    if (!(idLen === 1 && (idBuf[0] === 0x00 || idBuf[0] === 0x01))) {
      const isDir = (flags & 0x02) !== 0;
      const isMultiExtent = (flags & 0x80) !== 0;
      let name;
      let mode = isDir ? 0o040555 : 0o100444;
      let effMtime = mtimeMs;

      if (isJoliet) {
        name = decodeUcs2BE(idBuf).replace(/;\d+$/, '');
      } else {
        const padAfterId = idLen % 2 === 0 ? 1 : 0;
        const suStart = offset + 33 + idLen + padAfterId;
        const suEnd = offset + recLen;
        const su = suStart < suEnd ? parseSystemUse(buf.subarray(suStart, suEnd)) : {};
        name = su.nm || idBuf.toString('ascii').replace(/;\d+$/, '').replace(/\.$/, '');
        if (su.mode != null) mode = su.mode;
        if (su.mtimeMs != null) effMtime = su.mtimeMs;
      }

      // Merge multi-extent file records
      const prev = entries.length > 0 ? entries[entries.length - 1] : null;
      if (prev && prev._pendingMulti && prev.name === name && !isDir) {
        prev.extents.push({ lba: extentLba, length: dataLen });
        prev.size += dataLen;
        prev._pendingMulti = isMultiExtent;
      } else {
        entries.push({
          name,
          isDir,
          lba: extentLba,
          size: dataLen,
          extents: isDir ? [] : [{ lba: extentLba, length: dataLen }],
          mtimeMs: effMtime,
          mode,
          _pendingMulti: isMultiExtent,
        });
      }
    }

    offset += recLen;
  }

  return entries.map(({ _pendingMulti, ...e }) => e);
}

export class IsoReader {
  constructor(readRange, totalSize, info) {
    this.readRange = readRange;
    this.totalSize = totalSize;
    this.volumeLabel = info.volumeLabel;
    this.useJoliet = info.useJoliet;
    this.root = info.root;
    this._dirCache = new Map();
  }

  static async open(readRange, totalSize) {
    if (totalSize < 18 * SECTOR_SIZE) {
      throw new Error('Not a valid ISO 9660 image (too small)');
    }
    let pvd = null;
    let svd = null;

    for (let sector = 16; sector < 64; sector++) {
      const off = sector * SECTOR_SIZE;
      if (off + SECTOR_SIZE > totalSize) break;
      const buf = await readRange(off, SECTOR_SIZE);
      const magic = buf.toString('ascii', 1, 6);
      if (magic !== 'CD001') break;
      const type = buf[0];
      if (type === 1 && !pvd) {
        pvd = buf;
      } else if (type === 2 && !svd) {
        const esc = buf.subarray(88, 91);
        if (esc[0] === 0x25 && esc[1] === 0x2f && (esc[2] === 0x40 || esc[2] === 0x43 || esc[2] === 0x45)) {
          svd = buf;
        }
      } else if (type === 255) {
        break;
      }
    }

    if (!pvd) {
      throw new Error('No ISO 9660 Primary Volume Descriptor found');
    }

    // Check if Primary root has Rock Ridge SUSP ('SP' signature)
    const pvdRootLba = pvd.readUInt32LE(156 + 2);
    const pvdRootLen = pvd.readUInt32LE(156 + 10);
    const pvdRootBuf = await readRange(pvdRootLba * SECTOR_SIZE, Math.min(SECTOR_SIZE, pvdRootLen));
    const hasRockRidge = pvdRootBuf.indexOf(Buffer.from([0x53, 0x50, 7, 1, 0xbe, 0xef])) !== -1;

    // Prefer Primary + Rock Ridge (full UTF-8 + POSIX mode); fallback to Joliet if no Rock Ridge
    const useJoliet = !hasRockRidge && Boolean(svd);
    const chosenVd = useJoliet ? svd : pvd;
    const rootLba = chosenVd.readUInt32LE(156 + 2);
    const rootLen = chosenVd.readUInt32LE(156 + 10);
    const volumeLabel = useJoliet
      ? decodeUcs2BE(svd.subarray(40, 72)).trim()
      : pvd.subarray(40, 72).toString('ascii').trim();

    return new IsoReader(readRange, totalSize, {
      volumeLabel,
      useJoliet,
      root: {
        name: '',
        path: '',
        isDir: true,
        lba: rootLba,
        size: rootLen,
        mtimeMs: parseShortDate(chosenVd, 156 + 18),
        mode: 0o040555,
      },
    });
  }

  async readDir(dirNode) {
    const cacheKey = `${dirNode.lba}:${dirNode.size}`;
    if (this._dirCache.has(cacheKey)) {
      return this._dirCache.get(cacheKey);
    }
    const buf = await this.readRange(dirNode.lba * SECTOR_SIZE, dirNode.size);
    const parsed = parseDirectoryBuffer(buf, { isJoliet: this.useJoliet });
    const entries = parsed.map((e) => ({
      ...e,
      path: dirNode.path ? `${dirNode.path}/${e.name}` : e.name,
    }));
    this._dirCache.set(cacheKey, entries);
    return entries;
  }

  async resolvePath(reqPath) {
    const cleaned = String(reqPath || '')
      .replace(/^\/+|\/+$/g, '');
    if (!cleaned) return this.root;
    const parts = cleaned.split('/').filter(Boolean);
    let cur = this.root;
    for (const part of parts) {
      if (!cur.isDir) return null;
      const children = await this.readDir(cur);
      const next = children.find((c) => c.name === part);
      if (!next) return null;
      cur = next;
    }
    return cur;
  }

  async listAllFiles() {
    const files = [];
    const walk = async (dirNode) => {
      const children = await this.readDir(dirNode);
      for (const child of children) {
        if (child.isDir) {
          await walk(child);
        } else {
          files.push(child);
        }
      }
    };
    await walk(this.root);
    return files;
  }

  /**
   * Read a byte range [start, start + length) from a file node using on-demand random access.
   */
  async readFileRange(fileNode, start, length) {
    if (fileNode.isDir) throw new Error('Cannot read file data from directory');
    if (length <= 0 || start >= fileNode.size) return Buffer.alloc(0);
    const toRead = Math.min(length, fileNode.size - start);
    const chunks = [];
    let filePos = 0;
    let rem = toRead;
    let curStart = start;

    for (const ext of fileNode.extents) {
      const extEnd = filePos + ext.length;
      if (curStart < extEnd && rem > 0) {
        const inExtOff = curStart - filePos;
        const take = Math.min(rem, ext.length - inExtOff);
        const absOff = ext.lba * SECTOR_SIZE + inExtOff;
        chunks.push(await this.readRange(absOff, take));
        curStart += take;
        rem -= take;
      }
      filePos = extEnd;
      if (rem === 0) break;
    }
    return chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, toRead);
  }

  async extractAll(outputDir) {
    const outRoot = path.resolve(outputDir);
    await fsp.mkdir(outRoot, { recursive: true });
    const files = await this.listAllFiles();
    const chunkSize = 256 * 1024;

    for (const file of files) {
      const safeRel = sanitizeArchivePath(file.path);
      const targetPath = path.resolve(outRoot, safeRel);
      if (!targetPath.startsWith(outRoot + path.sep) && targetPath !== outRoot) {
        throw new Error(`Refusing to write outside target directory: ${safeRel}`);
      }
      await fsp.mkdir(path.dirname(targetPath), { recursive: true });
      const fh = await fsp.open(targetPath, 'w', (file.mode & 0o777) || 0o644);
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
        const mtime = new Date(file.mtimeMs);
        await fsp.utimes(targetPath, mtime, mtime).catch(() => {});
      }
    }
    return files;
  }
}

/**
 * Virtual read-only filesystem combining multiple unlocked IsoReaders under one root
 * so a single WebDAV mount exposes every unlocked volume simultaneously.
 *
 * - Default (`merge = false`): each volume appears as `/<label>/...` (deduplicated).
 * - Merged  (`merge = true`):  all volumes' files are overlaid directly at `/` (first key wins on collision).
 */
export class MultiVolumeIsoView {
  constructor(mounts, { merge = false } = {}) {
    this.merge = merge;
    this.mounts = []; // [{ mountName, iso }]
    const usedNames = new Set();
    for (let i = 0; i < mounts.length; i++) {
      const base = String(mounts[i].label || mounts[i].iso.volumeLabel || `VOL_${i + 1}`)
        .replace(/[\\/\0]/g, '_')
        .trim() || `VOL_${i + 1}`;
      let name = base;
      let suffix = 2;
      while (usedNames.has(name)) {
        name = `${base}_${suffix++}`;
      }
      usedNames.add(name);
      this.mounts.push({ mountName: name, iso: mounts[i].iso });
    }
    this.volumeLabel = this.mounts.map((m) => m.mountName).join('+');
    this.root = {
      name: '',
      path: '',
      isDir: true,
      lba: 0,
      size: 0,
      mtimeMs: Date.now(),
      mode: 0o040555,
      _virtualRoot: true,
    };
  }

  async resolvePath(reqPath) {
    const cleaned = String(reqPath || '').replace(/^\/+|\/+$/g, '');
    if (!cleaned) return this.root;

    if (this.merge) {
      let foundDir = false;
      for (const m of this.mounts) {
        const node = await m.iso.resolvePath(cleaned);
        if (node) {
          if (!node.isDir) return { ...node, _iso: m.iso };
          foundDir = true;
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
          mtimeMs: Date.now(),
          mode: 0o040555,
          _mergedDir: true,
        };
      }
      return null;
    }

    const parts = cleaned.split('/').filter(Boolean);
    const top = parts[0];
    const rest = parts.slice(1).join('/');
    const mount = this.mounts.find((m) => m.mountName === top);
    if (!mount) return null;

    if (!rest) {
      return {
        name: mount.mountName,
        path: mount.mountName,
        isDir: true,
        lba: mount.iso.root.lba,
        size: mount.iso.root.size,
        mtimeMs: mount.iso.root.mtimeMs,
        mode: 0o040555,
        _mount: mount,
        _innerNode: mount.iso.root,
      };
    }

    const inner = await mount.iso.resolvePath(rest);
    if (!inner) return null;
    return {
      ...inner,
      path: `${mount.mountName}/${inner.path}`,
      _mount: mount,
      _iso: mount.iso,
      _innerNode: inner,
    };
  }

  async readDir(dirNode) {
    if (this.merge) {
      const targetPath = dirNode.path || '';
      const seen = new Map();
      for (const m of this.mounts) {
        const innerDir = await m.iso.resolvePath(targetPath);
        if (!innerDir || !innerDir.isDir) continue;
        const children = await m.iso.readDir(innerDir);
        for (const ch of children) {
          if (!seen.has(ch.name)) {
            seen.set(ch.name, {
              ...ch,
              _iso: m.iso,
              _mergedDir: ch.isDir,
            });
          }
        }
      }
      return Array.from(seen.values()).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    }

    if (dirNode._virtualRoot) {
      return this.mounts.map((m) => ({
        name: m.mountName,
        path: m.mountName,
        isDir: true,
        lba: m.iso.root.lba,
        size: m.iso.root.size,
        mtimeMs: m.iso.root.mtimeMs,
        mode: 0o040555,
        _mount: m,
        _innerNode: m.iso.root,
      }));
    }

    const mount = dirNode._mount;
    const innerChildren = await mount.iso.readDir(dirNode._innerNode);
    return innerChildren.map((ch) => ({
      ...ch,
      path: `${mount.mountName}/${ch.path}`,
      _mount: mount,
      _iso: mount.iso,
      _innerNode: ch,
    }));
  }

  async readFileRange(fileNode, start, length) {
    const iso = fileNode._iso || (fileNode._mount && fileNode._mount.iso);
    if (!iso) throw new Error('Missing ISO backing reader for file node');
    return iso.readFileRange(fileNode._innerNode || fileNode, start, length);
  }
}
