import fsp from 'node:fs/promises';
import path from 'node:path';
import { shardFileName } from './shards.mjs';

// ---------------------------------------------------------------------------
// GF(2^8) Arithmetic (primitive polynomial 0x11d: x^8 + x^4 + x^3 + x^2 + 1)
// ---------------------------------------------------------------------------

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);

(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    EXP[i] = EXP[i - 255];
  }
})();

// Precomputed 64 KiB multiplication table for fast bulk byte-buffer linear combinations
const MUL_TABLE = new Uint8Array(256 * 256);
for (let a = 0; a < 256; a++) {
  const row = a << 8;
  for (let b = 0; b < 256; b++) {
    MUL_TABLE[row | b] = a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]];
  }
}

export function gfMul(a, b) {
  return MUL_TABLE[(a << 8) | b];
}

export function gfInv(a) {
  if (a === 0) throw new Error('Division by zero in GF(256)');
  return EXP[255 - LOG[a]];
}

export function gfDiv(a, b) {
  if (b === 0) throw new Error('Division by zero in GF(256)');
  if (a === 0) return 0;
  return EXP[LOG[a] + 255 - LOG[b]];
}

/**
 * Compute dst[i] ^= gfMul(coeff, src[i]) across an entire byte buffer.
 */
function gfMulXorInto(dst, src, coeff, len) {
  if (coeff === 0) return;
  if (coeff === 1) {
    for (let i = 0; i < len; i++) dst[i] ^= src[i];
    return;
  }
  const base = coeff << 8;
  for (let i = 0; i < len; i++) {
    dst[i] ^= MUL_TABLE[base | src[i]];
  }
}

/**
 * Build systematic encoding matrix of size (k + m) x k over GF(256):
 *  - Top k rows: identity matrix (data shards 0..k-1)
 *  - Bottom m rows: Cauchy matrix C[i][j] = 1 / ((k + i) ^ j)
 * Every k x k submatrix of a Cauchy-extended identity matrix is guaranteed invertible over GF(256).
 */
export function buildEncodingMatrix(k, m) {
  if (k < 1 || m < 1 || k + m > 255) {
    throw new Error(`Invalid Reed-Solomon parameters: k=${k}, m=${m} (require k>=1, m>=1, k+m<=255)`);
  }
  const rows = [];
  for (let r = 0; r < k; r++) {
    const row = new Uint8Array(k);
    row[r] = 1;
    rows.push(row);
  }
  for (let p = 0; p < m; p++) {
    const row = new Uint8Array(k);
    const y = k + p;
    for (let c = 0; c < k; c++) {
      row[c] = gfInv(y ^ c);
    }
    rows.push(row);
  }
  return rows;
}

/**
 * Invert a k x k matrix over GF(256) using Gauss-Jordan elimination.
 */
export function invertMatrix(mat) {
  const k = mat.length;
  const aug = mat.map((row, i) => {
    const r = new Uint8Array(k * 2);
    r.set(row, 0);
    r[k + i] = 1;
    return r;
  });

  for (let col = 0; col < k; col++) {
    let pivot = col;
    while (pivot < k && aug[pivot][col] === 0) pivot++;
    if (pivot === k) {
      throw new Error('Singular matrix in Reed-Solomon inversion');
    }
    if (pivot !== col) {
      const tmp = aug[col];
      aug[col] = aug[pivot];
      aug[pivot] = tmp;
    }

    const invPivot = gfInv(aug[col][col]);
    if (invPivot !== 1) {
      const row = aug[col];
      for (let c = col; c < 2 * k; c++) {
        row[c] = gfMul(row[c], invPivot);
      }
    }

    const pivotRow = aug[col];
    for (let r = 0; r < k; r++) {
      if (r === col) continue;
      const factor = aug[r][col];
      if (factor === 0) continue;
      const row = aug[r];
      for (let c = col; c < 2 * k; c++) {
        row[c] ^= gfMul(factor, pivotRow[c]);
      }
    }
  }

  return aug.map((r) => r.slice(k));
}

// ---------------------------------------------------------------------------
// Shard Directory Parity Generation, Verification, and Self-Healing Repair
// ---------------------------------------------------------------------------

async function discoverIndexedShards(dirPath) {
  const resolved = path.resolve(dirPath);
  const entries = await fsp.readdir(resolved, { withFileTypes: true });
  const map = new Map();
  let digits = 4;

  for (const e of entries) {
    if (!e.isFile()) continue;
    const m = e.name.match(/^(\d+)\.img$/i);
    if (!m) continue;
    const idx = Number.parseInt(m[1], 10);
    digits = Math.max(digits, m[1].length);
    const full = path.join(resolved, e.name);
    const st = await fsp.stat(full);
    map.set(idx, { index: idx, path: full, size: st.size });
  }
  return { resolved, map, digits };
}

/**
 * Generate `parityCount` uniform random-looking Reed-Solomon parity shards (`k.img .. (k+m-1).img`)
 * in `shardsDir` from the `k` existing uniform data shards (`0000.img .. (k-1).img`).
 */
export async function generateParityShards({ shardsDir, parityCount, dataShards = null }) {
  const { resolved, map, digits } = await discoverIndexedShards(shardsDir);
  const k = dataShards ?? map.size;
  if (k < 1) throw new Error(`No data shards found in ${resolved}`);
  if (parityCount < 1 || k + parityCount > 255) {
    throw new Error(`Invalid parity count ${parityCount} for ${k} data shards`);
  }

  const dataHandles = [];
  let shardSize = null;
  try {
    for (let i = 0; i < k; i++) {
      const info = map.get(i);
      if (!info) throw new Error(`Missing data shard #${i} in ${resolved}`);
      if (shardSize === null) shardSize = info.size;
      else if (info.size !== shardSize) {
        throw new Error(
          `All data shards must be identical in size for Reed-Solomon parity (shard ${i} is ${info.size} B, expected ${shardSize} B)`,
        );
      }
      dataHandles.push(await fsp.open(info.path, 'r'));
    }

    const totalDigits = Math.max(digits, String(k + parityCount).length);
    const matrix = buildEncodingMatrix(k, parityCount);
    const parityPaths = [];
    const parityHandles = [];
    try {
      for (let p = 0; p < parityCount; p++) {
        const fp = path.join(resolved, shardFileName(k + p, totalDigits));
        parityPaths.push(fp);
        parityHandles.push(await fsp.open(fp, 'w'));
      }

      const chunkSize = 256 * 1024;
      const inBuf = Buffer.alloc(chunkSize);
      const outBufs = Array.from({ length: parityCount }, () => Buffer.alloc(chunkSize));

      for (let off = 0; off < shardSize; off += chunkSize) {
        const len = Math.min(chunkSize, shardSize - off);
        for (let p = 0; p < parityCount; p++) outBufs[p].fill(0, 0, len);

        for (let d = 0; d < k; d++) {
          const { bytesRead } = await dataHandles[d].read(inBuf, 0, len, off);
          if (bytesRead !== len) throw new Error(`Short read on data shard #${d}`);
          for (let p = 0; p < parityCount; p++) {
            const coeff = matrix[k + p][d];
            gfMulXorInto(outBufs[p], inBuf, coeff, len);
          }
        }

        for (let p = 0; p < parityCount; p++) {
          await parityHandles[p].write(outBufs[p], 0, len, off);
        }
      }
    } finally {
      for (const fh of parityHandles) await fh.close().catch(() => {});
    }

    return {
      shardsDir: resolved,
      dataShards: k,
      parityShards: parityCount,
      totalShards: k + parityCount,
      shardSize,
      parityFiles: parityPaths,
    };
  } finally {
    for (const fh of dataHandles) await fh.close().catch(() => {});
  }
}

/**
 * Verify all parity equations for a shard directory with `dataShards` data shards and `parityShards`
 * parity shards. Reports missing indices and any syndrome mismatches.
 */
export async function verifyParityShards({ shardsDir, dataShards, parityShards = null }) {
  const { resolved, map } = await discoverIndexedShards(shardsDir);
  const maxIdx = Math.max(...map.keys(), dataShards - 1);
  const m = parityShards ?? maxIdx + 1 - dataShards;
  if (m < 1) throw new Error('No parity shards found to verify');

  const missing = [];
  let shardSize = null;
  const handles = new Map();
  try {
    for (let i = 0; i < dataShards + m; i++) {
      const info = map.get(i);
      if (!info) {
        missing.push(i);
      } else {
        if (shardSize === null) shardSize = info.size;
        handles.set(i, await fsp.open(info.path, 'r'));
      }
    }

    if (missing.length > 0) {
      return {
        ok: false,
        repairable: missing.length <= m,
        dataShards,
        parityShards: m,
        missing,
        corruptedParityChecks: [],
      };
    }

    const matrix = buildEncodingMatrix(dataShards, m);
    const chunkSize = 256 * 1024;
    const inBuf = Buffer.alloc(chunkSize);
    const expected = Array.from({ length: m }, () => Buffer.alloc(chunkSize));
    const actual = Buffer.alloc(chunkSize);
    const failedParities = new Set();

    for (let off = 0; off < shardSize; off += chunkSize) {
      const len = Math.min(chunkSize, shardSize - off);
      for (let p = 0; p < m; p++) expected[p].fill(0, 0, len);

      for (let d = 0; d < dataShards; d++) {
        await handles.get(d).read(inBuf, 0, len, off);
        for (let p = 0; p < m; p++) {
          gfMulXorInto(expected[p], inBuf, matrix[dataShards + p][d], len);
        }
      }

      for (let p = 0; p < m; p++) {
        await handles.get(dataShards + p).read(actual, 0, len, off);
        if (!expected[p].subarray(0, len).equals(actual.subarray(0, len))) {
          failedParities.add(dataShards + p);
        }
      }
    }

    return {
      ok: failedParities.size === 0,
      repairable: true,
      dataShards,
      parityShards: m,
      missing: [],
      corruptedParityChecks: Array.from(failedParities),
    };
  } finally {
    for (const fh of handles.values()) await fh.close().catch(() => {});
  }
}

/**
 * Reconstruct up to `m` missing or known-corrupted shards (`corruptIndices`) in `shardsDir`
 * byte-for-byte using GF(256) Reed-Solomon inversion!
 *
 * When `m >= 2` and a single unknown shard is silently corrupted (no missing files),
 * automatically locates which shard is corrupt by testing each single-shard erasure hypothesis!
 */
export async function repairShards({ shardsDir, dataShards, parityShards = null, corruptIndices = [] }) {
  const { resolved, map, digits } = await discoverIndexedShards(shardsDir);
  if (map.size < dataShards) {
    throw new Error(`Cannot repair: need at least ${dataShards} healthy shards, found only ${map.size}`);
  }
  const maxIdx = Math.max(...map.keys(), dataShards - 1);
  const m = parityShards ?? maxIdx + 1 - dataShards;
  if (m < 1) throw new Error('No parity shards available for repair');
  const total = dataShards + m;

  const badSet = new Set(corruptIndices);
  for (let i = 0; i < total; i++) {
    if (!map.has(i)) badSet.add(i);
  }

  // If no shards are missing or marked corrupt, run verification; if corrupt & m >= 2, auto-locate single bad shard!
  if (badSet.size === 0) {
    const check = await verifyParityShards({ shardsDir: resolved, dataShards, parityShards: m });
    if (check.ok) {
      return { shardsDir: resolved, repaired: [], message: 'All shards already healthy' };
    }
    if (m < 2) {
      throw new Error(
        'Corruption detected, but automatic single-shard localization requires at least 2 parity shards (or pass --corrupt <index>)',
      );
    }
    // Locate single corrupted shard by checking which subset of (total - 1) shards is self-consistent
    const located = await locateSingleCorruptShard(resolved, map, dataShards, m);
    if (located === -1) {
      throw new Error('Multiple shards appear corrupted; specify --corrupt <idx> or ensure <= 1 unknown error');
    }
    badSet.add(located);
  }

  if (badSet.size > m) {
    throw new Error(`Too many missing/corrupt shards (${badSet.size}); parity can recover at most ${m}`);
  }

  // Choose any `dataShards` healthy shards to form an invertible k x k submatrix
  const healthyIndices = [];
  let shardSize = null;
  for (let i = 0; i < total && healthyIndices.length < dataShards; i++) {
    if (!badSet.has(i) && map.has(i)) {
      healthyIndices.push(i);
      if (shardSize === null) shardSize = map.get(i).size;
      else if (map.get(i).size !== shardSize) {
        throw new Error(`Shard size mismatch on healthy shard #${i}`);
      }
    }
  }
  if (healthyIndices.length < dataShards) {
    throw new Error(`Insufficient healthy shards (${healthyIndices.length}/${dataShards})`);
  }

  const fullMatrix = buildEncodingMatrix(dataShards, m);
  const subMatrix = healthyIndices.map((idx) => fullMatrix[idx]);
  const invSub = invertMatrix(subMatrix); // invSub * healthyShards = dataShards[0..k-1]

  const targets = Array.from(badSet).sort((a, b) => a - b);
  // For each target shard t, its recovery row is: fullMatrix[t] * invSub (a length-k vector over GF(256))
  const recoveryRows = targets.map((t) => {
    const targetRow = fullMatrix[t];
    const combined = new Uint8Array(dataShards);
    for (let c = 0; c < dataShards; c++) {
      let acc = 0;
      for (let j = 0; j < dataShards; j++) {
        acc ^= gfMul(targetRow[j], invSub[j][c]);
      }
      combined[c] = acc;
    }
    return combined;
  });

  const totalDigits = Math.max(digits, String(total).length);
  const healthyHandles = [];
  const targetHandles = [];
  const repairedFiles = [];

  try {
    for (const idx of healthyIndices) {
      healthyHandles.push(await fsp.open(map.get(idx).path, 'r'));
    }
    for (const t of targets) {
      const fp = path.join(resolved, shardFileName(t, totalDigits));
      repairedFiles.push({ index: t, path: fp });
      targetHandles.push(await fsp.open(fp, 'w'));
    }

    const chunkSize = 256 * 1024;
    const inBuf = Buffer.alloc(chunkSize);
    const outBufs = Array.from({ length: targets.length }, () => Buffer.alloc(chunkSize));

    for (let off = 0; off < shardSize; off += chunkSize) {
      const len = Math.min(chunkSize, shardSize - off);
      for (let ti = 0; ti < targets.length; ti++) outBufs[ti].fill(0, 0, len);

      for (let hi = 0; hi < healthyIndices.length; hi++) {
        const { bytesRead } = await healthyHandles[hi].read(inBuf, 0, len, off);
        if (bytesRead !== len) throw new Error(`Short read on healthy shard #${healthyIndices[hi]}`);
        for (let ti = 0; ti < targets.length; ti++) {
          gfMulXorInto(outBufs[ti], inBuf, recoveryRows[ti][hi], len);
        }
      }

      for (let ti = 0; ti < targets.length; ti++) {
        await targetHandles[ti].write(outBufs[ti], 0, len, off);
      }
    }
  } finally {
    for (const fh of healthyHandles) await fh.close().catch(() => {});
    for (const fh of targetHandles) await fh.close().catch(() => {});
  }

  return {
    shardsDir: resolved,
    dataShards,
    parityShards: m,
    repaired: repairedFiles,
  };
}

/**
 * When m >= 2 and all shards exist but parity fails, test each candidate index `suspect` in [0, k+m-1]:
 * reconstruct `other` parity shard from k shards excluding `suspect` and check if it matches on disk!
 */
async function locateSingleCorruptShard(resolved, map, k, m) {
  const total = k + m;
  const fullMatrix = buildEncodingMatrix(k, m);
  const shardSize = map.get(0).size;
  const sampleSize = Math.min(shardSize, 65536);

  const handles = [];
  try {
    for (let i = 0; i < total; i++) handles.push(await fsp.open(map.get(i).path, 'r'));

    // Find first offset where parity disagrees so we only sample around the error!
    let errorOff = 0;
    const step = 65536;
    const buf = Buffer.alloc(step);
    const pExp = Buffer.alloc(step);
    const pAct = Buffer.alloc(step);
    outer: for (let off = 0; off < shardSize; off += step) {
      const len = Math.min(step, shardSize - off);
      for (let p = 0; p < m; p++) {
        pExp.fill(0, 0, len);
        for (let d = 0; d < k; d++) {
          await handles[d].read(buf, 0, len, off);
          gfMulXorInto(pExp, buf, fullMatrix[k + p][d], len);
        }
        await handles[k + p].read(pAct, 0, len, off);
        if (!pExp.subarray(0, len).equals(pAct.subarray(0, len))) {
          errorOff = off;
          break outer;
        }
      }
    }

    const len = Math.min(sampleSize, shardSize - errorOff);
    const samples = [];
    for (let i = 0; i < total; i++) {
      const s = Buffer.alloc(len);
      await handles[i].read(s, 0, len, errorOff);
      samples.push(s);
    }

    for (let suspect = 0; suspect < total; suspect++) {
      const others = [];
      for (let i = 0; i < total; i++) if (i !== suspect) others.push(i);
      const basis = others.slice(0, k);
      const checkIndices = others.slice(k); // at least 1 check shard since m >= 2!

      const invBasis = invertMatrix(basis.map((idx) => fullMatrix[idx]));
      let allMatch = true;
      for (const chk of checkIndices) {
        const chkRow = fullMatrix[chk];
        const coeffs = new Uint8Array(k);
        for (let c = 0; c < k; c++) {
          let acc = 0;
          for (let j = 0; j < k; j++) acc ^= gfMul(chkRow[j], invBasis[j][c]);
          coeffs[c] = acc;
        }
        const recon = Buffer.alloc(len, 0);
        for (let bi = 0; bi < k; bi++) {
          gfMulXorInto(recon, samples[basis[bi]], coeffs[bi], len);
        }
        if (!recon.equals(samples[chk])) {
          allMatch = false;
          break;
        }
      }
      if (allMatch) return suspect;
    }
    return -1;
  } finally {
    for (const fh of handles) await fh.close().catch(() => {});
  }
}
