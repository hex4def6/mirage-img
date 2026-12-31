#!/usr/bin/env node
import fsp from 'node:fs/promises';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { autoMountIsoStream } from './automount.mjs';
import {
  auditContainer,
  createBlockPatchContainer,
  createContainer,
  createFilePatchContainer,
  detectContainerLayout,
  exportCombinedIso,
  formatBytes,
  openPatchedSession,
  parseSize,
  rotateHeader,
} from './container.mjs';
import { planIsoImage } from './iso.mjs';
import {
  addToEncryptedKeyring,
  generateKeyToken,
  initEncryptedKeyring,
  isEncryptedKeyringFile,
  loadEncryptedKeyring,
  parseKeyToken,
  removeFromEncryptedKeyring,
  TOKEN_PREFIX,
} from './keyring.mjs';
import { startNbdServer } from './nbd.mjs';
import { generateParityShards, repairShards, verifyParityShards } from './parity.mjs';
import { joinContainer, ShardReader, splitContainer } from './shards.mjs';
import { generateSigningKeypair } from './sign.mjs';
import { createTorrent } from './torrent.mjs';
import { startWebDavServer } from './webdav.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_UNLOCK_PATH = path.resolve(__dirname, '..', 'web', 'unlock.html');

function printHelp() {
  console.log(`
mirage — Plausibly deniable multi-key encrypted images & shard directories for BitTorrent

USAGE:
  mirage token         generate|inspect [...]
  mirage keyring       init|add|list|remove <file.keyring> [...]
  mirage pack          -o <out.img|shards_dir> [options] -v <key[,key2]:path[:label]> ...
  mirage diff-files    -o <patch.img|shards_dir> [--public-diff <old:new>] [-d <key:old:new[:label]>]...
  mirage diff-iso      -o <patch.img|shards_dir> -d <key:old.iso:new.iso[:label]>... [--chunk-size 2K]
  mirage rotate-header <img|shards_dir> -o <header_v2.img> -r <oldKey:newKey1[,newKey2]>...
  mirage keygen        -o <key_prefix>
  mirage parity        <shards_dir> -m <parity_count> [--data-shards <k>]
  mirage verify-parity <shards_dir> --data-shards <k> [-m <parity_count>]
  mirage repair        <shards_dir> --data-shards <k> [-m <parity_count>] [--corrupt <idx>]...
  mirage split         <input.img|shards_dir> -s <shard_size> -o <shards_dir> [--pad-last]
  mirage join          <shards_dir> -o <out.img>
  mirage list          <img|shards_dir> [-p <patch>]... [-k <key|token>]... [--keyring <file>] [--header <file>] [--verify-pub <pub>]
  mirage extract       <img|shards_dir> -o <out_dir> [-p <patch>]... [-k <key|token>]... [--keyring <file>] [--header <file>] [--verify-pub <pub>]
  mirage unlock        <img|shards_dir> -o <out.iso|dir> [-p <patch>]... [-k <key|token>]... [--keyring <file>] [--combined] [--header <file>] [--verify-pub <pub>]
  mirage mount         <img|shards_dir> [-p <patch>]... [-k <key|token>]... [--keyring <file>] [--mode webdav|auto-iso|nbd] [--header <file>] [--verify-pub <pub>]
  mirage torrent       <img|shards_dir> [-o <out.torrent>] [-t <tracker>]... [--webseed <url>]...
  mirage audit         <img|shards_dir>

KEY TOKENS & ENCRYPTED KEYRINGS:
  mirage token generate --label VAULT --sign ./publisher.key
      Generates a copy-pasteable mirage1:... token with a 256-bit secret + pinned publisher pubkey.
  mirage keyring init ./my.keyring
  mirage keyring add  ./my.keyring "mirage1:..."
  mirage mount ./shards --keyring ./my.keyring --mode auto-iso
      Prompts once for your master passphrase, unlocks all stored tokens, and auto-verifies pinned signatures.

MOUNT MODES (--mode):
  webdav    (default) Live in-memory localhost WebDAV (zero plaintext on disk; Windows/Linux/macOS)
  auto-iso  Streams unlocked/patched ISO to temp (RAM /dev/shm on Linux) and attaches natively
            via Mount-DiskImage (Windows) / udisksctl (Linux) / hdiutil (macOS), avoiding Windows'
            50 MB WebDAV limit. Auto-unmounts & securely wipes temp ISO on Ctrl+C.
  nbd       Read-only Linux kernel Network Block Device (zero plaintext on disk; supports block diffs)

SECURITY & RESILIENCE OPTIONS:
  --sign <publisher.key>      Embed Ed25519 signature inside encrypted volumes/patches (pack/diff-*)
  --verify-pub <pub.pub>      Require valid Ed25519 publisher signature on open (list/extract/unlock/mount)
  --parity <m>                Generate m uniform Reed-Solomon parity shards (pack/diff-* with --shard-size)
  --header <header_v2.img>    Apply a 64 KiB key-rotation header override without modifying base shards
`);
}

/**
 * Split a key-prefixed spec where the key field itself may contain `mirage1:...` tokens
 * (which contain a colon right after `mirage1`).
 */
function splitKeyPrefix(spec) {
  let idx = 0;
  while (idx < spec.length) {
    if (spec.startsWith(TOKEN_PREFIX, idx)) {
      idx += TOKEN_PREFIX.length;
      while (idx < spec.length && spec[idx] !== ',' && spec[idx] !== ':') idx++;
      if (spec[idx] === ',') {
        idx++;
        continue;
      }
      if (spec[idx] === ':') {
        return [spec.slice(0, idx), spec.slice(idx + 1)];
      }
      return null;
    }
    if (spec[idx] === ':') {
      return [spec.slice(0, idx), spec.slice(idx + 1)];
    }
    idx++;
  }
  return null;
}

function parseVolumeSpec(spec, { rawIso = false } = {}) {
  const split = splitKeyPrefix(spec);
  if (!split) {
    throw new Error(`Invalid volume spec "${spec}" (expected "key[,key2]:path[:label]")`);
  }
  const [passPart, rest] = split;
  let inputPath = rest;
  let label = '';
  const searchFrom = rest.length > 2 && rest[1] === ':' ? 2 : 0;
  const labelColon = rest.indexOf(':', searchFrom);
  if (labelColon !== -1) {
    inputPath = rest.slice(0, labelColon);
    label = rest.slice(labelColon + 1);
  }
  if (!inputPath) {
    throw new Error(`Missing input path in volume spec "${spec}"`);
  }
  const passphrases = passPart.includes(',') ? passPart.split(',') : [passPart];
  return {
    passphrases,
    inputPath,
    label: label || path.basename(path.resolve(inputPath)),
    rawIso,
  };
}

function parseDiffSpec(spec) {
  const split = splitKeyPrefix(spec);
  if (!split) {
    throw new Error(`Invalid diff spec "${spec}" (expected "key[,key2]:oldPath:newPath[:label]")`);
  }
  const [passPart, rest] = split;
  const parts = rest.split(':');
  if (parts.length < 2) {
    throw new Error(`Invalid diff spec "${spec}" (expected "key[,key2]:oldPath:newPath[:label]")`);
  }
  const oldPath = parts[0];
  const newPath = parts[1];
  const label = parts[2] || '';
  const passphrases = passPart.includes(',') ? passPart.split(',') : [passPart];
  return { passphrases, oldPath, newPath, label };
}

function parseRotateSpec(spec) {
  const split = splitKeyPrefix(spec);
  if (!split) {
    throw new Error(`Invalid rotate spec "${spec}" (expected "oldKey:newKey1[,newKey2]")`);
  }
  const [oldPassphrase, newPart] = split;
  const newKeys = newPart.split(',').filter(Boolean);
  if (newKeys.length === 0) {
    throw new Error(`Missing new key(s) in rotate spec "${spec}"`);
  }
  return { oldPassphrase, newKeys };
}

async function promptPassphrase(promptText = 'Passphrase: ') {
  if (!process.stdin.isTTY) {
    const chunks = [];
    for await (const c of process.stdin) chunks.push(c);
    return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
  }
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    const origWrite = rl._writeToOutput.bind(rl);
    rl._writeToOutput = (str) => {
      if (rl.stdoutMuted) {
        if (str.includes('\n') || str.includes('\r')) origWrite('\n');
      } else {
        origWrite(str);
      }
    };
    rl.stdoutMuted = false;
    rl.question(promptText, (answer) => {
      rl.close();
      resolve(answer);
    });
    rl.stdoutMuted = true;
  });
}

function parseFlags(argv) {
  const positionals = [];
  const flags = {};
  const multi = {};
  const valueFlags = new Set([
    '-o', '--output',
    '--public',
    '--public-label',
    '--public-iso',
    '--public-diff',
    '-d', '--diff',
    '-p', '--patch',
    '-r', '--rotate',
    '--header',
    '--current-header',
    '--sign',
    '--pub',
    '--verify-pub',
    '--label',
    '--pass',
    '--master-pass',
    '-m', '--parity',
    '--data-shards',
    '--corrupt',
    '--chunk-size',
    '-v', '--volume',
    '--raw-iso',
    '--manifest',
    '-s', '--shard-size',
    '--size',
    '--padding',
    '--block-size',
    '-k', '--key', '--passphrase',
    '--keyfile',
    '--keyring',
    '--mode',
    '--port',
    '--host',
    '-t', '--tracker',
    '--webseed',
    '--piece-length',
    '--name',
    '--comment',
    '--format',
  ]);
  const repeatableFlags = new Set([
    '-v', '--volume',
    '--raw-iso',
    '-d', '--diff',
    '-p', '--patch',
    '-r', '--rotate',
    '--corrupt',
    '-k', '--key', '--passphrase',
    '--keyring',
    '-t', '--tracker',
    '--webseed',
  ]);

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith('-')) {
      const eq = arg.indexOf('=');
      let key = arg;
      let val = true;
      if (eq !== -1) {
        key = arg.slice(0, eq);
        val = arg.slice(eq + 1);
      } else if (valueFlags.has(key)) {
        if (i + 1 >= argv.length) throw new Error(`Missing value for option ${key}`);
        val = argv[++i];
      }
      if (repeatableFlags.has(key)) {
        if (!multi[key]) multi[key] = [];
        multi[key].push(val);
      } else {
        flags[key] = val;
      }
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, flags, multi };
}

function getFlag(flags, ...names) {
  for (const n of names) {
    if (flags[n] !== undefined) return flags[n];
  }
  return undefined;
}

function getMulti(multi, ...names) {
  const out = [];
  for (const n of names) {
    if (multi[n]) out.push(...multi[n]);
  }
  return out;
}

async function resolveKeyringMasterPass(flags, promptText = 'Keyring master passphrase: ') {
  const fromFlag = getFlag(flags, '--master-pass');
  if (fromFlag !== undefined) return fromFlag;
  if (process.env.MIRAGE_KEYRING_PASS !== undefined) return process.env.MIRAGE_KEYRING_PASS;
  return promptPassphrase(promptText);
}

async function loadKeyringFile(keyringPath, flags = {}) {
  const resolved = path.resolve(keyringPath);
  if (await isEncryptedKeyringFile(resolved)) {
    const masterPass = await resolveKeyringMasterPass(flags, `Master passphrase for ${path.basename(resolved)}: `);
    const kr = await loadEncryptedKeyring(resolved, masterPass);
    return kr.entries.map((e) => e.token);
  }

  const baseDir = path.dirname(resolved);
  const text = await fsp.readFile(resolved, 'utf8');
  const trimmed = text.trim();
  if (!trimmed) return [];

  if (resolved.endsWith('.json') || trimmed.startsWith('[')) {
    const parsed = JSON.parse(trimmed);
    if (!Array.isArray(parsed)) throw new Error(`Keyring JSON must be an array: ${resolved}`);
    return parsed.map((item) => {
      if (typeof item === 'string') return item;
      return {
        passphrase: item.passphrase ?? item.key ?? '',
        token: item.token,
        keyfile: item.keyfile ? path.resolve(baseDir, item.keyfile) : null,
      };
    });
  }

  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));
}

async function hasPublicUnencryptedRegion(target) {
  const reader = await ShardReader.open(target);
  try {
    const layout = await detectContainerLayout(reader);
    return layout.hasPublicRegion;
  } finally {
    await reader.close();
  }
}

async function resolveKeys(flags, multi, { target = null, allowEmptyIfPublic = true } = {}) {
  const keyfile = getFlag(flags, '--keyfile') || null;
  const keys = [];

  for (const krPath of getMulti(multi, '--keyring')) {
    keys.push(...(await loadKeyringFile(krPath, flags)));
  }

  for (const pass of getMulti(multi, '-k', '--key', '--passphrase')) {
    keys.push(keyfile ? { passphrase: pass, keyfile } : pass);
  }

  if (keys.length === 0) {
    if (process.env.MIRAGE_KEYS) {
      for (const line of process.env.MIRAGE_KEYS.split(/\r?\n/).filter(Boolean)) {
        keys.push(keyfile ? { passphrase: line, keyfile } : line);
      }
    } else if (process.env.MIRAGE_KEY !== undefined) {
      keys.push(keyfile ? { passphrase: process.env.MIRAGE_KEY, keyfile } : process.env.MIRAGE_KEY);
    } else if (keyfile) {
      keys.push({ passphrase: '', keyfile });
    } else if (allowEmptyIfPublic && target && !getFlag(flags, '--no-public') && (await hasPublicUnencryptedRegion(target))) {
      return [];
    } else {
      const pass = await promptPassphrase('Volume passphrase or mirage1: token: ');
      keys.push(pass);
    }
  }
  return keys;
}

async function cmdToken(argv) {
  const [sub, ...rest] = argv;
  const { positionals, flags } = parseFlags(rest);
  if (sub === 'generate' || sub === 'gen') {
    const token = await generateKeyToken({
      passphrase: getFlag(flags, '--pass', '-k', '--passphrase') ?? null,
      keyfile: getFlag(flags, '--keyfile') || null,
      signPrivateKey: getFlag(flags, '--sign') || null,
      publicKey: getFlag(flags, '--pub', '--verify-pub') || null,
      label: getFlag(flags, '--label') || '',
    });
    console.log(token);
    return;
  }
  if (sub === 'inspect') {
    const tok = positionals[0];
    if (!tok) throw new Error('Usage: mirage token inspect <mirage1:...>');
    const info = parseKeyToken(tok);
    console.log(`Mirage Key Token (v1):`);
    console.log(`  Label hint:      ${info.label || '(none)'}`);
    console.log(`  Has passphrase:  ${info.passphrase ? `yes (${info.passphrase.length} chars)` : 'no'}`);
    console.log(`  Embedded keyfile:${info.keyfileBytes ? ` yes (${info.keyfileBytes.length} bytes)` : ' no'}`);
    console.log(`  Pinned pubkey:   ${info.pubFingerprint ? `yes (Ed25519 ${info.pubFingerprint})` : 'no'}`);
    return;
  }
  throw new Error('Usage: mirage token <generate|inspect> [options]');
}

async function cmdKeyring(argv) {
  const [sub, ...rest] = argv;
  const { positionals, flags } = parseFlags(rest);
  const krFile = positionals[0];
  if (!sub || !krFile) {
    throw new Error('Usage: mirage keyring <init|add|list|remove> <file.keyring> [args...]');
  }

  if (sub === 'init') {
    const master = await resolveKeyringMasterPass(flags, 'Set master passphrase for new keyring: ');
    const res = await initEncryptedKeyring(krFile, master);
    console.log(`Initialized encrypted keyring: ${res.filePath} (mode 0600, scrypt + AES-256-GCM)`);
    return;
  }

  if (sub === 'add') {
    const tokenOrPass = positionals[1] ?? (await promptPassphrase('Key token (mirage1:...) or passphrase to add: '));
    const master = await resolveKeyringMasterPass(flags);
    const res = await addToEncryptedKeyring(krFile, master, {
      tokenOrPassphrase: tokenOrPass,
      keyfile: getFlag(flags, '--keyfile') || null,
      publicKey: getFlag(flags, '--pub', '--verify-pub') || null,
      label: getFlag(flags, '--label') || '',
    });
    console.log(`Added [${res.entry.label}] to ${path.resolve(krFile)} (${res.count} total key(s))`);
    return;
  }

  if (sub === 'list') {
    const master = await resolveKeyringMasterPass(flags);
    const kr = await loadEncryptedKeyring(krFile, master);
    console.log(`Encrypted Keyring: ${path.resolve(krFile)} (${kr.entries.length} key(s), updated ${kr.updatedAt})`);
    kr.entries.forEach((e, i) => {
      const parsed = parseKeyToken(e.token);
      const pinned = parsed.pubFingerprint ? ` | pub=${parsed.pubFingerprint.slice(0, 12)}…` : '';
      const kf = parsed.keyfileBytes ? ` | keyfile=${parsed.keyfileBytes.length}B` : '';
      console.log(`  ${i + 1}. [${e.label}]${kf}${pinned} (added ${e.addedAt})`);
    });
    return;
  }

  if (sub === 'remove' || sub === 'rm') {
    const target = positionals[1];
    if (!target) throw new Error('Usage: mirage keyring remove <file.keyring> <index_or_label>');
    const master = await resolveKeyringMasterPass(flags);
    const res = await removeFromEncryptedKeyring(krFile, master, target);
    console.log(`Removed [${res.removed.label}] from ${path.resolve(krFile)} (${res.count} remaining)`);
    return;
  }

  throw new Error(`Unknown keyring subcommand: ${sub} (expected init, add, list, remove)`);
}

async function cmdKeygen(argv) {
  const { flags } = parseFlags(argv);
  const outputPrefix = getFlag(flags, '-o', '--output');
  if (!outputPrefix) throw new Error('Usage: mirage keygen -o <output_prefix>');
  const res = await generateSigningKeypair({ outputPrefix });
  console.log(`Generated Ed25519 publisher signing keypair:`);
  console.log(`  Private key: ${res.privateKeyPath} (keep secret — pass to --sign)`);
  console.log(`  Public key:  ${res.publicKeyPath} (share with recipients — pass to --verify-pub)`);
  console.log(`  Fingerprint: ${res.fingerprint}`);
}

async function cmdParity(argv) {
  const { positionals, flags } = parseFlags(argv);
  const shardsDir = positionals[0];
  const mRaw = getFlag(flags, '-m', '--parity');
  if (!shardsDir || !mRaw) {
    throw new Error('Usage: mirage parity <shards_dir> -m <parity_count> [--data-shards <k>]');
  }
  const dataShards = getFlag(flags, '--data-shards') ? Number(getFlag(flags, '--data-shards')) : null;
  const res = await generateParityShards({ shardsDir, parityCount: Number(mRaw), dataShards });
  console.log(`Generated ${res.parityShards} Reed-Solomon parity shard(s) in ${res.shardsDir}`);
  console.log(`  Data shards:   ${res.dataShards} × ${formatBytes(res.shardSize)}`);
  console.log(`  Parity shards: ${res.parityShards} × ${formatBytes(res.shardSize)} (can survive any ${res.parityShards} lost shards)`);
}

async function cmdVerifyParity(argv) {
  const { positionals, flags } = parseFlags(argv);
  const shardsDir = positionals[0];
  const kRaw = getFlag(flags, '--data-shards');
  if (!shardsDir || !kRaw) {
    throw new Error('Usage: mirage verify-parity <shards_dir> --data-shards <k> [-m <parity_count>]');
  }
  const m = getFlag(flags, '-m', '--parity') ? Number(getFlag(flags, '-m', '--parity')) : null;
  const res = await verifyParityShards({ shardsDir, dataShards: Number(kRaw), parityShards: m });
  if (res.ok) {
    console.log(`PASS: All ${res.dataShards} data + ${res.parityShards} parity shards verified healthy.`);
  } else {
    console.log(`FAIL: Parity check failed.`);
    if (res.missing.length > 0) console.log(`  Missing shards: ${res.missing.join(', ')}`);
    if (res.corruptedParityChecks.length > 0) console.log(`  Failed parity rows: ${res.corruptedParityChecks.join(', ')}`);
    console.log(`  Repairable: ${res.repairable ? 'YES (run mirage repair)' : 'NO'}`);
    process.exitCode = 1;
  }
}

async function cmdRepair(argv) {
  const { positionals, flags, multi } = parseFlags(argv);
  const shardsDir = positionals[0];
  const kRaw = getFlag(flags, '--data-shards');
  if (!shardsDir || !kRaw) {
    throw new Error('Usage: mirage repair <shards_dir> --data-shards <k> [-m <parity_count>] [--corrupt <idx>]...');
  }
  const m = getFlag(flags, '-m', '--parity') ? Number(getFlag(flags, '-m', '--parity')) : null;
  const corruptIndices = getMulti(multi, '--corrupt').map((x) => Number(x));
  const res = await repairShards({ shardsDir, dataShards: Number(kRaw), parityShards: m, corruptIndices });
  if (res.repaired.length === 0) {
    console.log(res.message);
  } else {
    console.log(`Repaired ${res.repaired.length} shard(s) in ${res.shardsDir}:`);
    for (const r of res.repaired) {
      console.log(`  • Shard #${r.index} -> ${r.path}`);
    }
  }
}

async function cmdRotateHeader(argv) {
  const { positionals, flags, multi } = parseFlags(argv);
  const target = positionals[0];
  const outputHeaderPath = getFlag(flags, '-o', '--output');
  const rotateSpecs = getMulti(multi, '-r', '--rotate');
  if (!target || !outputHeaderPath || rotateSpecs.length === 0) {
    throw new Error('Usage: mirage rotate-header <img|shards_dir> -o <header_v2.img> -r <oldPass:newPass1[,newPass2]>...');
  }
  const updates = rotateSpecs.map(parseRotateSpec);
  const res = await rotateHeader({
    imagePath: target,
    currentHeaderPath: getFlag(flags, '--current-header') || null,
    outputHeaderPath,
    updates,
  });
  console.log(`Generated 64 KiB key-rotation header override: ${res.outputHeaderPath}`);
  console.log(`  Active slots: ${res.activeSlots} / 128 (all omitted/old keys revoked; unused slots randomized)`);
  for (const v of res.volumes) {
    console.log(`  • [${v.label || 'unnamed'}]: ${v.newKeyCount} active key(s)`);
  }
  console.log(`\nUse with existing base shards (zero re-upload needed):`);
  console.log(`  mirage mount ${target} --header ${res.outputHeaderPath} -k <newPass>`);
}

async function cmdPack(argv) {
  const { flags, multi } = parseFlags(argv);
  const outputPath = getFlag(flags, '-o', '--output');
  if (!outputPath) {
    throw new Error('pack requires -o <output.img | shards_dir>');
  }

  const volumes = [];
  const manifestPath = getFlag(flags, '--manifest');
  if (manifestPath) {
    const raw = JSON.parse(await fsp.readFile(manifestPath, 'utf8'));
    if (!Array.isArray(raw)) throw new Error('Manifest JSON must be an array of volume definitions');
    const baseDir = path.dirname(path.resolve(manifestPath));
    for (const item of raw) {
      const mappedKeys = Array.isArray(item.keys)
        ? item.keys.map((k) =>
            typeof k === 'string'
              ? { passphrase: k, keyfile: null }
              : { passphrase: k.passphrase ?? '', keyfile: k.keyfile ? path.resolve(baseDir, k.keyfile) : null },
          )
        : undefined;
      volumes.push({
        ...item,
        keys: mappedKeys,
        inputPath: item.inputPath ? path.resolve(baseDir, item.inputPath) : undefined,
        keyfile: item.keyfile ? path.resolve(baseDir, item.keyfile) : undefined,
      });
    }
  }

  for (const spec of getMulti(multi, '-v', '--volume')) {
    volumes.push(parseVolumeSpec(spec, { rawIso: false }));
  }
  for (const spec of getMulti(multi, '--raw-iso')) {
    volumes.push(parseVolumeSpec(spec, { rawIso: true }));
  }

  const publicIsoFlag = getFlag(flags, '--public-iso');
  const publicDirFlag = getFlag(flags, '--public');
  const publicPath = publicIsoFlag || publicDirFlag || null;
  const publicRawIso = Boolean(publicIsoFlag);
  const publicLabel = getFlag(flags, '--public-label') || 'PUBLIC';

  if (volumes.length === 0 && !publicPath) {
    throw new Error('Specify at least one volume via -v "pass[,pass2]:path[:label]", --public <path>, --raw-iso, or --manifest');
  }

  const shardSize = getFlag(flags, '-s', '--shard-size') || null;
  const totalSize = getFlag(flags, '--size') || null;
  const paddingPercent = getFlag(flags, '--padding') !== undefined ? Number(getFlag(flags, '--padding')) : 25;
  const blockSize = getFlag(flags, '--block-size') ? parseSize(getFlag(flags, '--block-size')) : 65536;
  const compress = Boolean(getFlag(flags, '--compress'));
  const format = getFlag(flags, '--format') || 'iso';
  const signPrivateKey = getFlag(flags, '--sign') || null;
  const parityCount = getFlag(flags, '-m', '--parity') ? Number(getFlag(flags, '-m', '--parity')) : 0;

  const res = await createContainer({
    outputPath,
    volumes,
    publicPath,
    publicLabel,
    publicRawIso,
    signPrivateKey,
    parityCount,
    totalSize,
    shardSize,
    blockSize,
    format,
    compress,
    paddingPercent,
  });

  console.log(`\nCreated Mirage container: ${res.outputPath}`);
  console.log(
    `  Layout:       ${
      res.isSharded
        ? `${res.shardCount} data shards${res.parityCount > 0 ? ` + ${res.parityCount} parity shards` : ''} × ${formatBytes(res.shardSize)}`
        : 'Single file'
    }`,
  );
  if (res.signed) {
    console.log(`  Signature:    Ed25519 publisher signature embedded inside encrypted payloads`);
  }
  if (res.hasPublicRegion) {
    console.log(
      `  Public ISO:   [${res.publicLabel}] ${formatBytes(res.publicIsoSize)} (${res.publicFileCount >= 0 ? `${res.publicFileCount} unencrypted files` : 'raw ISO'}) at offset 0 — natively mountable with zero keys`,
    );
  }
  console.log(`  Total size:   ${formatBytes(res.totalSize)} (${res.totalBlockSlots} × ${formatBytes(res.blockSize)} hidden blocks starting at ${formatBytes(res.mirageBaseOffset)})`);
  console.log(`  Used / Noise: ${res.usedBlocks} encrypted blocks / ${res.freeNoiseBlocks} CSPRNG noise blocks`);
  console.log(`  Hidden vols:  ${res.volumes.length}`);
  for (const v of res.volumes) {
    const keyNote = v.keyCount > 1 ? ` keys=${v.keyCount}` : '';
    console.log(
      `    • [${v.label || 'unnamed'}] format=${v.format}${v.compressed ? '+gzip' : ''}${keyNote} files=${v.fileCount >= 0 ? v.fileCount : 'raw-iso'} payload=${formatBytes(v.streamBytes)} (${v.blocksUsed} blocks)`,
    );
  }

  if (getFlag(flags, '--with-web-unlock')) {
    const destDir = res.isSharded ? res.outputPath : path.dirname(res.outputPath);
    const destFile = path.join(destDir, 'unlock.html');
    await fsp.copyFile(WEB_UNLOCK_PATH, destFile);
    console.log(`  Web unlocker: ${destFile}`);
  }

  if (getFlag(flags, '--torrent')) {
    const trackers = getMulti(multi, '-t', '--tracker');
    const webSeeds = getMulti(multi, '--webseed');
    const t = await createTorrent({
      targetPath: res.outputPath,
      trackers,
      webSeeds,
      comment: getFlag(flags, '--comment') || '',
      isPrivate: Boolean(getFlag(flags, '--private')),
    });
    console.log(`\nGenerated BitTorrent metadata:`);
    console.log(`  Torrent file: ${t.torrentPath}`);
    console.log(`  InfoHash:     ${t.infoHash}`);
    console.log(`  Pieces:       ${t.pieceCount} × ${formatBytes(t.pieceLength)}`);
    console.log(`  Magnet URI:   ${t.magnetUri}`);
  }
}

async function cmdDiffFiles(argv) {
  const { flags, multi } = parseFlags(argv);
  const outputPath = getFlag(flags, '-o', '--output');
  if (!outputPath) {
    throw new Error('diff-files requires -o <patch.img | patch_shards_dir>');
  }

  let publicDiff = null;
  const pubSpec = getFlag(flags, '--public-diff');
  if (pubSpec) {
    const colon = pubSpec.indexOf(':');
    if (colon === -1) throw new Error('--public-diff expects "oldDir:newDir"');
    publicDiff = {
      baseDir: pubSpec.slice(0, colon),
      newDir: pubSpec.slice(colon + 1),
      label: getFlag(flags, '--public-label') || 'PUBLIC',
    };
  }

  const volumeDiffs = getMulti(multi, '-d', '--diff').map((s) => {
    const parsed = parseDiffSpec(s);
    return {
      passphrases: parsed.passphrases,
      baseDir: parsed.oldPath,
      newDir: parsed.newPath,
      label: parsed.label || path.basename(path.resolve(parsed.newPath)),
    };
  });

  if (!publicDiff && volumeDiffs.length === 0) {
    throw new Error('Specify --public-diff "oldDir:newDir" and/or -d "pass:oldDir:newDir[:label]"');
  }

  const res = await createFilePatchContainer({
    outputPath,
    publicDiff,
    volumeDiffs,
    signPrivateKey: getFlag(flags, '--sign') || null,
    parityCount: getFlag(flags, '-m', '--parity') ? Number(getFlag(flags, '-m', '--parity')) : 0,
    shardSize: getFlag(flags, '-s', '--shard-size') || null,
    totalSize: getFlag(flags, '--size') || null,
    paddingPercent: getFlag(flags, '--padding') !== undefined ? Number(getFlag(flags, '--padding')) : 25,
  });

  console.log(`\nCreated file-level patch container: ${res.outputPath} (${formatBytes(res.totalSize)})`);
  if (res.signed) console.log(`  Signed: Ed25519 publisher signature embedded`);
  if (res.publicSummary) {
    const p = res.publicSummary;
    console.log(`  Public patch [${p.label}]: +${p.added} added, ~${p.modified} modified, -${p.deleted} deleted`);
  }
  for (const d of res.diffSummaries) {
    console.log(`  Volume patch [${d.label}]: +${d.added} added, ~${d.modified} modified, -${d.deleted} deleted`);
  }

  if (getFlag(flags, '--torrent')) {
    const t = await createTorrent({
      targetPath: res.outputPath,
      trackers: getMulti(multi, '-t', '--tracker'),
      webSeeds: getMulti(multi, '--webseed'),
      comment: getFlag(flags, '--comment') || '',
      isPrivate: Boolean(getFlag(flags, '--private')),
    });
    console.log(`\nGenerated patch torrent: ${t.torrentPath}`);
    console.log(`  InfoHash:   ${t.infoHash}`);
    console.log(`  Magnet URI: ${t.magnetUri}`);
  }
}

async function cmdDiffIso(argv) {
  const { flags, multi } = parseFlags(argv);
  const outputPath = getFlag(flags, '-o', '--output');
  if (!outputPath) {
    throw new Error('diff-iso requires -o <patch.img | patch_shards_dir>');
  }
  const chunkSize = getFlag(flags, '--chunk-size') ? parseSize(getFlag(flags, '--chunk-size')) : 2048;
  const isoDiffs = getMulti(multi, '-d', '--diff').map((s) => {
    const parsed = parseDiffSpec(s);
    return {
      passphrases: parsed.passphrases,
      baseIsoPath: parsed.oldPath,
      newIsoPath: parsed.newPath,
      label: parsed.label || path.basename(path.resolve(parsed.newPath), '.iso'),
      chunkSize,
    };
  });
  if (isoDiffs.length === 0) {
    throw new Error('Specify at least one -d "pass:old.iso:new.iso[:label]"');
  }

  const res = await createBlockPatchContainer({
    outputPath,
    isoDiffs,
    signPrivateKey: getFlag(flags, '--sign') || null,
    parityCount: getFlag(flags, '-m', '--parity') ? Number(getFlag(flags, '-m', '--parity')) : 0,
    shardSize: getFlag(flags, '-s', '--shard-size') || null,
    totalSize: getFlag(flags, '--size') || null,
    paddingPercent: getFlag(flags, '--padding') !== undefined ? Number(getFlag(flags, '--padding')) : 25,
  });

  console.log(`\nCreated block-level ISO binary patch container: ${res.outputPath} (${formatBytes(res.totalSize)})`);
  if (res.signed) console.log(`  Signed: Ed25519 publisher signature embedded`);
  for (const d of res.diffSummaries) {
    const pct = d.newSize > 0 ? ((d.changedBytes / d.newSize) * 100).toFixed(2) : '0.00';
    console.log(
      `  ISO diff [${d.label}]: ${formatBytes(d.baseSize)} -> ${formatBytes(d.newSize)} | ${d.extentCount} ops | ${formatBytes(d.changedBytes)} changed (${pct}%)`,
    );
  }

  if (getFlag(flags, '--torrent')) {
    const t = await createTorrent({
      targetPath: res.outputPath,
      trackers: getMulti(multi, '-t', '--tracker'),
      webSeeds: getMulti(multi, '--webseed'),
      comment: getFlag(flags, '--comment') || '',
      isPrivate: Boolean(getFlag(flags, '--private')),
    });
    console.log(`\nGenerated patch torrent: ${t.torrentPath}`);
    console.log(`  InfoHash:   ${t.infoHash}`);
    console.log(`  Magnet URI: ${t.magnetUri}`);
  }
}

async function cmdSplit(argv) {
  const { positionals, flags } = parseFlags(argv);
  const inputPath = positionals[0];
  const outputDir = getFlag(flags, '-o', '--output');
  const shardSizeRaw = getFlag(flags, '-s', '--shard-size');
  if (!inputPath || !outputDir || !shardSizeRaw) {
    throw new Error('Usage: mirage split <input.img> -s <shard_size> -o <output_dir> [--pad-last]');
  }
  const res = await splitContainer({
    inputPath,
    outputDir,
    shardSize: parseSize(shardSizeRaw),
    padLastShard: Boolean(getFlag(flags, '--pad-last')),
  });
  console.log(`Split into ${res.shardCount} shards (${formatBytes(res.shardSize)} each) in ${res.outputDir}`);
  console.log(`Total size: ${formatBytes(res.totalSize)}`);
}

async function cmdJoin(argv) {
  const { positionals, flags } = parseFlags(argv);
  const inputDir = positionals[0];
  const outputPath = getFlag(flags, '-o', '--output');
  if (!inputDir || !outputPath) {
    throw new Error('Usage: mirage join <shards_dir> -o <output.img>');
  }
  const res = await joinContainer({ inputDir, outputPath });
  console.log(`Joined ${res.shardCount} shards into ${res.outputPath} (${formatBytes(res.totalSize)})`);
}

function openSessionOpts(flags, multi, target, keys) {
  return {
    imagePath: target,
    patchPaths: getMulti(multi, '-p', '--patch'),
    keys,
    includePublic: !getFlag(flags, '--no-public'),
    headerOverridePath: getFlag(flags, '--header') || null,
    verifyPublicKey: getFlag(flags, '--verify-pub') || null,
  };
}

async function cmdList(argv) {
  const { positionals, flags, multi } = parseFlags(argv);
  const target = positionals[0];
  if (!target) throw new Error('Usage: mirage list <img|shards_dir> [-p <patch>]... [-k <pass>]... [--keyring <file>]');
  const keys = await resolveKeys(flags, multi, { target });
  const session = await openPatchedSession(openSessionOpts(flags, multi, target, keys));
  try {
    const totalShown = (session.publicView ? 1 : 0) + session.volumes.length;
    if (getFlag(flags, '--verify-pub')) {
      console.log(`Ed25519 publisher signature verified OK.`);
    }
    if (totalShown > 1 || session.patchContainersLoaded > 0 || session.unmatchedCount > 0 || session.duplicateKeyMatches > 0) {
      console.log(
        `Opened ${totalShown} volume(s) across ${session.shardReader.shardCount} base shard(s)` +
          (session.patchContainersLoaded > 0 ? ` + ${session.patchContainersLoaded} patch container(s)` : '') +
          (session.publicView ? ' (including unencrypted public region)' : '') +
          (session.duplicateKeyMatches > 0 ? ` (${session.duplicateKeyMatches} duplicate key(s) merged)` : '') +
          (session.unmatchedCount > 0 ? ` (${session.unmatchedCount} key(s) did not match)` : ''),
      );
    }
    if (session.publicView) {
      const entries = await session.publicView.listAllFiles();
      const pNote = session.publicPatchCount > 0 ? ` +${session.publicPatchCount} patch(es)` : '';
      console.log(
        `Volume: ${session.publicView.volumeLabel || 'PUBLIC'} | unencrypted public ISO${pNote} | files=${entries.length}`,
      );
      for (const e of entries) {
        console.log(`  ${String(formatBytes(e.size)).padStart(12)}  ${e.path}`);
      }
    }
    for (const vol of session.volumes) {
      const iso = vol.isIso ? await vol.openIso() : null;
      const entries = iso ? await iso.listAllFiles() : [];
      const pNote = vol.patchCount > 0 ? ` +${vol.patchCount} patch(es)` : '';
      console.log(
        `Volume: ${vol.label || iso?.volumeLabel || '(unnamed)'} | encrypted=${vol.isIso ? 'iso' : 'mfs'}${vol.isCompressed ? '+gzip' : ''}${pNote} | files=${entries.length}`,
      );
      for (const e of entries) {
        console.log(`  ${String(formatBytes(e.size)).padStart(12)}  ${e.path}`);
      }
    }
  } finally {
    await session.close();
  }
}

async function cmdExtract(argv) {
  const { positionals, flags, multi } = parseFlags(argv);
  const target = positionals[0];
  const outputDir = getFlag(flags, '-o', '--output');
  if (!target || !outputDir) {
    throw new Error('Usage: mirage extract <img|shards_dir> -o <output_dir> [-p <patch>]... [-k <pass>]... [--keyring <file>]');
  }
  const keys = await resolveKeys(flags, multi, { target });
  const session = await openPatchedSession(openSessionOpts(flags, multi, target, keys));
  const outRoot = path.resolve(outputDir);
  await fsp.mkdir(outRoot, { recursive: true });
  const usedNames = new Set();
  const totalVols = (session.publicView ? 1 : 0) + session.volumes.length;

  try {
    if (session.publicView) {
      const base = (session.publicView.volumeLabel || 'PUBLIC').replace(/[\\/\0]/g, '_');
      usedNames.add(base);
      const dest = totalVols === 1 ? outRoot : path.join(outRoot, base);
      const files = await session.publicView.extractAll(dest);
      console.log(`Extracted ${files.length} public unencrypted files -> ${dest}`);
    }
    for (let i = 0; i < session.volumes.length; i++) {
      const vol = session.volumes[i];
      const base = (vol.label || `VOL_${i + 1}`).replace(/[\\/\0]/g, '_');
      let folder = base;
      let n = 2;
      while (usedNames.has(folder)) folder = `${base}_${n++}`;
      usedNames.add(folder);

      const dest = totalVols === 1 ? outRoot : path.join(outRoot, folder);
      const iso = await vol.openIso();
      const files = await iso.extractAll(dest);
      console.log(`Extracted ${files.length} files from [${vol.label || folder}] -> ${dest}`);
    }
  } finally {
    await session.close();
  }
}

async function cmdUnlock(argv) {
  const { positionals, flags, multi } = parseFlags(argv);
  const target = positionals[0];
  const outputPath = getFlag(flags, '-o', '--output');
  if (!target || !outputPath) {
    throw new Error('Usage: mirage unlock <img|shards_dir> -o <out.iso|out_dir> [-p <patch>]... [-k <pass>]... [--keyring <file>] [--combined]');
  }
  const keys = await resolveKeys(flags, multi, { target });
  const opts = openSessionOpts(flags, multi, target, keys);
  const combined = Boolean(getFlag(flags, '--combined'));

  if (combined) {
    const res = await exportCombinedIso({
      ...opts,
      outputIsoPath: outputPath,
      label: getFlag(flags, '--name') || 'MIRAGE_ALL',
    });
    console.log(
      `Unlocked ${res.volumeCount} volume(s) [${res.labels.join(', ')}] into combined ISO -> ${res.outputIsoPath} (${formatBytes(res.isoSize)})`,
    );
    printIsoMountHints(res.outputIsoPath);
    return;
  }

  const session = await openPatchedSession(opts);
  try {
    const totalVols = (session.publicView ? 1 : 0) + session.volumes.length;
    if (totalVols === 1 && session.volumes.length === 1) {
      const vol = session.volumes[0];
      if (vol.filePatchCount > 0) {
        await session.close();
        const res = await exportCombinedIso({
          ...opts,
          outputIsoPath: outputPath,
          label: vol.label || 'MIRAGE',
          includePublic: false,
        });
        console.log(`Unlocked patched volume [${vol.label}] -> ${res.outputIsoPath} (${formatBytes(res.isoSize)})`);
        printIsoMountHints(res.outputIsoPath);
        return;
      }
      const outFile = path.resolve(outputPath);
      await fsp.mkdir(path.dirname(outFile), { recursive: true });
      const fh = await fsp.open(outFile, 'w');
      let total = 0;
      try {
        for await (const c of vol.streamRawIsoBytes()) {
          await fh.write(c, 0, c.length, total);
          total += c.length;
        }
      } finally {
        await fh.close();
      }
      console.log(`Unlocked volume [${vol.label || 'unnamed'}]${vol.blockPatchCount > 0 ? ` (+${vol.blockPatchCount} binary patch)` : ''} -> ${outFile} (${formatBytes(total)})`);
      printIsoMountHints(outFile);
      return;
    }

    if (totalVols === 1 && session.publicView && session.publicPatchCount === 0) {
      const outFile = path.resolve(outputPath);
      await fsp.mkdir(path.dirname(outFile), { recursive: true });
      const data = await session.shardReader.readAt(0, session.publicIsoSize);
      await fsp.writeFile(outFile, data);
      console.log(`Exported unencrypted public ISO -> ${outFile} (${formatBytes(data.length)})`);
      printIsoMountHints(outFile);
      return;
    }

    const outDir = path.resolve(outputPath);
    await fsp.mkdir(outDir, { recursive: true });
    const used = new Set();

    if (session.publicView && session.publicPatchCount === 0) {
      const name = (session.publicView.volumeLabel || 'PUBLIC').replace(/[\\/\0]/g, '_');
      used.add(name);
      const isoFile = path.join(outDir, `${name}.iso`);
      const data = await session.shardReader.readAt(0, session.publicIsoSize);
      await fsp.writeFile(isoFile, data);
      console.log(`Exported public [${name}] -> ${isoFile} (${formatBytes(data.length)})`);
    }

    for (let i = 0; i < session.volumes.length; i++) {
      const vol = session.volumes[i];
      const base = (vol.label || `VOL_${i + 1}`).replace(/[\\/\0]/g, '_');
      let name = base;
      let n = 2;
      while (used.has(name)) name = `${base}_${n++}`;
      used.add(name);
      const isoFile = path.join(outDir, `${name}.iso`);
      const fh = await fsp.open(isoFile, 'w');
      let total = 0;
      try {
        for await (const c of vol.streamRawIsoBytes()) {
          await fh.write(c, 0, c.length, total);
          total += c.length;
        }
      } finally {
        await fh.close();
      }
      console.log(`Unlocked [${vol.label || name}] -> ${isoFile} (${formatBytes(total)})`);
    }
  } finally {
    await session.close();
  }
}

function printIsoMountHints(isoPath) {
  console.log(`\nMount natively with zero drivers:`);
  console.log(`  Windows: Double-click the .iso or run: Mount-DiskImage -ImagePath "${isoPath}"`);
  console.log(`  Linux:   udisksctl loop-setup -f "${isoPath}"   (or: sudo mount -o loop,ro "${isoPath}" /mnt)`);
  console.log(`  macOS:   open "${isoPath}"   (or: hdiutil attach "${isoPath}")`);
}

async function cmdMount(argv) {
  const { positionals, flags, multi } = parseFlags(argv);
  const target = positionals[0];
  if (!target) {
    throw new Error('Usage: mirage mount <img|shards_dir> [-p <patch>]... [-k <pass>]... [--keyring <file>] [--mode webdav|auto-iso|nbd]');
  }
  const keys = await resolveKeys(flags, multi, { target });
  const opts = openSessionOpts(flags, multi, target, keys);
  const mode = (getFlag(flags, '--mode') || 'webdav').toLowerCase();
  const merge = Boolean(getFlag(flags, '--merge'));
  const host = getFlag(flags, '--host') || '127.0.0.1';
  const port = getFlag(flags, '--port') ? Number(getFlag(flags, '--port')) : mode === 'nbd' ? 10809 : 0;

  const session = await openPatchedSession(opts);

  let cleanup;
  if (mode === 'webdav') {
    const view = await session.openUnifiedIsoView({ merge, includePublicInView: opts.includePublic });
    const dav = await startWebDavServer(view, { host, port });
    cleanup = async () => {
      await dav.close();
      await session.close();
    };
    const labels = [];
    if (session.publicView) labels.push(`${session.publicView.volumeLabel || 'PUBLIC'} (unencrypted)`);
    for (const v of session.volumes) labels.push(v.label || 'unnamed');
    console.log(
      `\nMounted ${labels.length} volume(s) [${labels.join(', ')}] in-memory via WebDAV (zero plaintext on disk)` +
        (session.patchContainersLoaded > 0 ? ` with ${session.patchContainersLoaded} patch layer(s)` : ''),
    );
    if (labels.length > 1) {
      console.log(`  Layout:   ${merge ? 'Merged overlay at /' : 'One top-level folder per volume'}`);
    }
    console.log(`  Endpoint: ${dav.url}`);
    console.log(`  Shards:   ${session.shardReader.shardCount} (${formatBytes(session.shardReader.totalSize)})`);
    console.log(`\nAttach as a native drive:`);
    console.log(`  Windows:  net use Z: ${dav.url}   (tip: use --mode auto-iso for files > 50 MB)`);
    console.log(`  Linux:    gio mount dav://${dav.host}:${dav.port}/   (or open in Files/Dolphin)`);
    console.log(`  macOS:    mkdir -p /tmp/mirage && mount_webdav ${dav.url} /tmp/mirage`);
    console.log(`  Browser:  open ${dav.url}`);
    console.log(`\nPress Ctrl+C to unmount and wipe keys from memory.`);
  } else if (mode === 'auto-iso') {
    // Stage unlocked/patched/combined ISO to RAM/temp and attach natively via OS ISO driver!
    let isoStream;
    let label = 'MIRAGE';
    const totalVols = (session.publicView ? 1 : 0) + session.volumes.length;
    if (totalVols === 1 && session.volumes.length === 1 && session.volumes[0].filePatchCount === 0) {
      label = session.volumes[0].label || 'MIRAGE';
      isoStream = session.volumes[0].streamRawIsoBytes();
    } else {
      const isoList = [];
      if (session.publicView) {
        isoList.push({ label: session.publicView.volumeLabel || 'PUBLIC', iso: session.publicView });
      }
      for (const v of session.volumes) {
        isoList.push({ label: v.label || 'VOL', iso: await v.openIso() });
      }
      const allFiles = [];
      const used = new Set();
      for (let i = 0; i < isoList.length; i++) {
        const base = isoList[i].label.replace(/[\\/\0]/g, '_') || `VOL_${i + 1}`;
        let pref = base;
        let n = 2;
        while (used.has(pref)) pref = `${base}_${n++}`;
        used.add(pref);
        const files = await isoList[i].iso.listAllFiles();
        for (const f of files) {
          const relPath = isoList.length === 1 ? f.path : `${pref}/${f.path}`;
          allFiles.push({
            relPath,
            size: f.size,
            mtimeMs: f.mtimeMs,
            mode: f.mode & 0o777,
            stream: async function* () {
              const chunk = 256 * 1024;
              for (let off = 0; off < f.size; off += chunk) {
                yield await isoList[i].iso.readFileRange(f, off, Math.min(chunk, f.size - off));
              }
            },
          });
        }
      }
      label = isoList.length === 1 ? isoList[0].label : 'MIRAGE_ALL';
      const plan = planIsoImage(allFiles, { label });
      isoStream = plan.streamBytes();
    }

    const mounted = await autoMountIsoStream(isoStream, { label });
    cleanup = async () => {
      await mounted.unmount();
      await session.close();
    };
    console.log(`\nAuto-mounted [${label}] natively via OS ISO driver (${formatBytes(mounted.totalBytes)})`);
    console.log(`  Mountpoint: ${mounted.mountPoint}`);
    console.log(`  Staging:    ${mounted.isoPath}${mounted.isRamDisk ? ' (RAM /dev/shm)' : ''}`);
    console.log(`\nPress Ctrl+C to cleanly unmount and securely wipe staged ISO.`);
  } else if (mode === 'nbd') {
    if (session.volumes.length > 1 || (session.volumes.length === 1 && session.publicView)) {
      await session.close();
      throw new Error('NBD exports a single block device; pass --no-public with a single key, or use --mode webdav / --mode auto-iso.');
    }
    const isoSrc = session.volumes.length === 1
      ? await session.volumes[0].getIsoByteSource()
      : {
          totalSize: session.publicIsoSize,
          readRange: (off, len) => session.shardReader.readAt(off, len),
        };
    const nbd = await startNbdServer(isoSrc, { host, port });
    cleanup = async () => {
      await nbd.close();
      await session.close();
    };
    console.log(`\nExporting as read-only Linux NBD block device (zero plaintext on disk)`);
    console.log(`  Endpoint: ${nbd.host}:${nbd.port} (export "${nbd.exportName}", ${formatBytes(isoSrc.totalSize)})`);
    console.log(`\nMount on Linux:`);
    console.log(`  sudo modprobe nbd`);
    console.log(`  sudo nbd-client ${nbd.host} ${nbd.port} /dev/nbd0 -N ${nbd.exportName} -r`);
    console.log(`  sudo mount -o ro /dev/nbd0 /mnt`);
    console.log(`\nPress Ctrl+C to stop server and wipe keys from memory.`);
  } else {
    await session.close();
    throw new Error(`Unknown mount mode "${mode}" (expected "webdav", "auto-iso", or "nbd")`);
  }

  await new Promise((resolve) => {
    const stop = async () => {
      console.log('\nUnmounting Mirage volume(s)...');
      await cleanup();
      resolve();
    };
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
  });
}

async function cmdTorrent(argv) {
  const { positionals, flags, multi } = parseFlags(argv);
  const target = positionals[0];
  if (!target) {
    throw new Error('Usage: mirage torrent <img|shards_dir> [-o <out.torrent>] [-t <tracker>]...');
  }
  const res = await createTorrent({
    targetPath: target,
    outputPath: getFlag(flags, '-o', '--output') || null,
    name: getFlag(flags, '--name') || null,
    pieceLength: getFlag(flags, '--piece-length') ? parseSize(getFlag(flags, '--piece-length')) : null,
    trackers: getMulti(multi, '-t', '--tracker'),
    webSeeds: getMulti(multi, '--webseed'),
    comment: getFlag(flags, '--comment') || '',
    isPrivate: Boolean(getFlag(flags, '--private')),
  });
  console.log(`Torrent created: ${res.torrentPath}`);
  console.log(`  Name:       ${res.name}`);
  console.log(`  Files:      ${res.fileCount} (${formatBytes(res.totalBytes)})`);
  console.log(`  Pieces:     ${res.pieceCount} × ${formatBytes(res.pieceLength)}`);
  console.log(`  InfoHash:   ${res.infoHash}`);
  console.log(`  Magnet URI: ${res.magnetUri}`);
}

async function cmdAudit(argv) {
  const { positionals } = parseFlags(argv);
  const target = positionals[0];
  if (!target) throw new Error('Usage: mirage audit <img|shards_dir>');
  const res = await auditContainer(target);
  console.log(`Forensic Audit: ${res.targetPath}`);
  console.log(`  Mode:        ${res.isSharded ? `Sharded directory (${res.shardCount} shards)` : 'Single file'}`);
  console.log(`  Total Size:  ${formatBytes(res.size)} (${res.size} bytes)`);
  if (res.hasPublicRegion) {
    console.log(`  Public ISO:  ${formatBytes(res.publicIsoSize)} unencrypted at offset 0 (hidden region starts at ${formatBytes(res.mirageBaseOffset)})`);
    console.log(`  Hidden Size: ${formatBytes(res.hiddenRegionSize)} audited for uniformity`);
  }
  console.log(`  Entropy:     ${res.entropyBitsPerByte} bits/byte (ideal uniform random = 8.000000)`);
  console.log(`  Chi-Square:  ${res.chiSquare} (255 dof; typical uniform range ~200–310)`);
  console.log(`  Signatures:  ${res.leakedSignatures.length === 0 ? 'None detected in hidden region' : res.leakedSignatures.join(', ')}`);
  console.log(`  Verdict:     ${res.passesRandomnessCheck ? 'PASS — hidden region indistinguishable from uniform random bytes' : 'FAIL'}`);
  if (!res.passesRandomnessCheck) process.exitCode = 1;
}

async function main() {
  const [, , cmd, ...rest] = process.argv;
  if (!cmd || cmd === '-h' || cmd === '--help' || cmd === 'help') {
    printHelp();
    return;
  }
  switch (cmd) {
    case 'token':
      await cmdToken(rest);
      break;
    case 'keyring':
      await cmdKeyring(rest);
      break;
    case 'pack':
      await cmdPack(rest);
      break;
    case 'diff-files':
      await cmdDiffFiles(rest);
      break;
    case 'diff-iso':
      await cmdDiffIso(rest);
      break;
    case 'rotate-header':
      await cmdRotateHeader(rest);
      break;
    case 'keygen':
      await cmdKeygen(rest);
      break;
    case 'parity':
      await cmdParity(rest);
      break;
    case 'verify-parity':
      await cmdVerifyParity(rest);
      break;
    case 'repair':
      await cmdRepair(rest);
      break;
    case 'split':
      await cmdSplit(rest);
      break;
    case 'join':
      await cmdJoin(rest);
      break;
    case 'list':
      await cmdList(rest);
      break;
    case 'extract':
      await cmdExtract(rest);
      break;
    case 'unlock':
      await cmdUnlock(rest);
      break;
    case 'mount':
      await cmdMount(rest);
      break;
    case 'torrent':
      await cmdTorrent(rest);
      break;
    case 'audit':
      await cmdAudit(rest);
      break;
    default:
      console.error(`Unknown command: ${cmd}`);
      printHelp();
      process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exitCode = 1;
});
