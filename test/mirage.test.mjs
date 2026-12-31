import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import EventEmitter from 'node:events';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Duplex } from 'node:stream';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { chooseTempIsoDir, secureDeleteFile } from '../src/automount.mjs';
import { sanitizeArchivePath } from '../src/archive.mjs';
import {
  auditContainer,
  createBlockPatchContainer,
  createContainer,
  createFilePatchContainer,
  exportCombinedIso,
  exportVolumeIso,
  extractVolume,
  listVolume,
  openPatchedSession,
  openVolume,
  openVolumes,
  rotateHeader,
} from '../src/container.mjs';
import { planIsoImage } from '../src/iso.mjs';
import {
  addToEncryptedKeyring,
  generateKeyToken,
  initEncryptedKeyring,
  isEncryptedKeyringFile,
  loadEncryptedKeyring,
  parseKeyToken,
  removeFromEncryptedKeyring,
} from '../src/keyring.mjs';
import { deriveMasterKey, SCRYPT_N, SCRYPT_P, SCRYPT_R } from '../src/crypto.mjs';
import { attachNbdConnection } from '../src/nbd.mjs';
import { repairShards, verifyParityShards } from '../src/parity.mjs';
import { joinContainer, splitContainer } from '../src/shards.mjs';
import { generateSigningKeypair } from '../src/sign.mjs';
import { createTorrent } from '../src/torrent.mjs';
import { createWebDavHandler } from '../src/webdav.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');

async function makeTempDir(prefix = 'mirage-test-') {
  return fsp.mkdtemp(path.join(os.tmpdir(), prefix));
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

async function invokeWebDav(handler, { method = 'GET', url = '/', headers = {} } = {}) {
  const lowerHeaders = {};
  for (const [k, v] of Object.entries(headers)) lowerHeaders[k.toLowerCase()] = v;
  const req = {
    method,
    url,
    headers: lowerHeaders,
    async *[Symbol.asyncIterator]() {},
  };
  let status = 200;
  let resHeaders = {};
  const chunks = [];
  let resolveEnd;
  const ended = new Promise((r) => {
    resolveEnd = r;
  });
  const res = new EventEmitter();
  res.headersSent = false;
  res.destroyed = false;
  res.writeHead = (code, hdrs = {}) => {
    status = code;
    for (const [k, v] of Object.entries(hdrs)) resHeaders[k.toLowerCase()] = v;
    res.headersSent = true;
  };
  res.write = (chunk) => {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    return true;
  };
  res.end = (chunk) => {
    if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    resolveEnd();
  };
  await handler(req, res);
  await ended;
  return { status, headers: resHeaders, body: Buffer.concat(chunks) };
}

function createSocketPair() {
  const a = new Duplex({
    read() {},
    write(chunk, _enc, cb) {
      queueMicrotask(() => b.push(chunk));
      cb();
    },
  });
  const b = new Duplex({
    read() {},
    write(chunk, _enc, cb) {
      queueMicrotask(() => a.push(chunk));
      cb();
    },
  });
  a.on('finish', () => queueMicrotask(() => b.push(null)));
  b.on('finish', () => queueMicrotask(() => a.push(null)));
  return [a, b];
}

test('path traversal sanitization rejects dangerous paths', () => {
  assert.equal(sanitizeArchivePath('docs/readme.txt'), 'docs/readme.txt');
  assert.equal(sanitizeArchivePath('a/./b/c.bin'), 'a/b/c.bin');
  assert.throws(() => sanitizeArchivePath('../secret.txt'));
  assert.throws(() => sanitizeArchivePath('a/../../etc/passwd'));
  assert.throws(() => sanitizeArchivePath('/etc/passwd'));
  assert.throws(() => sanitizeArchivePath('C:\\Windows\\System32'));
  assert.throws(() => sanitizeArchivePath('bad\0name.txt'));
});

test('multi-key sharded container, lossless split/join, ISO validation, audit, WebDAV, NBD, and BitTorrent', async () => {
  const tmp = await makeTempDir();
  try {
    // Prepare 3 distinct volumes with nested dirs, spaces, long filenames, and binary payloads
    const binaryPayload = crypto.randomBytes(180_000);
    const keyfileBuf = crypto.randomBytes(64);
    const keyfilePath = path.join(tmp, 'secret.key');
    await fsp.writeFile(keyfilePath, keyfileBuf);

    const shardDir = path.join(tmp, 'release_shards');
    const created = await createContainer({
      outputPath: shardDir,
      shardSize: '256K',
      paddingPercent: 30,
      volumes: [
        {
          passphrase: 'decoy-password',
          label: 'PUBLIC_DOCS',
          files: [
            { relPath: 'README.txt', data: 'Totally normal public readme file.\n' },
            { relPath: 'notes/Project Plan 2026.md', data: '# Public Roadmap\nNothing hidden here.\n' },
          ],
        },
        {
          passphrase: 'vault-alpha-key',
          label: 'ALPHA_VAULT',
          files: [
            { relPath: 'secret/manifesto.txt', data: 'ALPHA SECRET CONTENT 42\n' },
            { relPath: 'media/sample-random-blob.bin', data: binaryPayload },
          ],
        },
        {
          passphrase: 'vault-beta-key',
          keyfile: keyfilePath,
          label: 'BETA_KEYFILE',
          compress: true,
          files: [
            { relPath: 'deep/nested/folder/Keys & Certs (Final).txt', data: 'BETA KEYFILE PROTECTED PAYLOAD\n' },
          ],
        },
      ],
    });

    assert.equal(created.isSharded, true);
    assert.ok(created.shardCount >= 3, `expected >= 3 shards, got ${created.shardCount}`);

    // 1. Forensic randomness audit across all shards
    const audit = await auditContainer(shardDir, [
      'MRG1',
      'MFS1',
      'CD001',
      'ALPHA SECRET',
      'BETA KEYFILE',
      'manifesto.txt',
      'PUBLIC_DOCS',
    ]);
    assert.equal(audit.passesRandomnessCheck, true, `Audit failed: ${JSON.stringify(audit)}`);
    assert.deepEqual(audit.leakedSignatures, []);
    assert.ok(audit.entropyBitsPerByte > 7.99);

    // 2. Unlock each key independently and verify strict isolation
    const list1 = await listVolume({ imagePath: shardDir, passphrase: 'decoy-password' });
    assert.deepEqual(
      list1.entries.map((e) => e.path).sort(),
      ['README.txt', 'notes/Project Plan 2026.md'],
    );

    const list2 = await listVolume({ imagePath: shardDir, passphrase: 'vault-alpha-key' });
    assert.deepEqual(
      list2.entries.map((e) => e.path).sort(),
      ['media/sample-random-blob.bin', 'secret/manifesto.txt'],
    );

    const list3 = await listVolume({
      imagePath: shardDir,
      passphrase: 'vault-beta-key',
      keyfile: keyfilePath,
    });
    assert.deepEqual(
      list3.entries.map((e) => e.path),
      ['deep/nested/folder/Keys & Certs (Final).txt'],
    );

    // Wrong key or missing keyfile must fail identically
    await assert.rejects(
      () => listVolume({ imagePath: shardDir, passphrase: 'wrong-password' }),
      /No matching volume/,
    );
    await assert.rejects(
      () => listVolume({ imagePath: shardDir, passphrase: 'vault-beta-key' }),
      /No matching volume/,
    );

    // 3. Extract volume 2 and verify exact binary integrity
    const extractDir = path.join(tmp, 'extracted_alpha');
    await extractVolume({ imagePath: shardDir, passphrase: 'vault-alpha-key', outputDir: extractDir });
    const extractedTxt = await fsp.readFile(path.join(extractDir, 'secret/manifesto.txt'), 'utf8');
    assert.equal(extractedTxt, 'ALPHA SECRET CONTENT 42\n');
    const extractedBin = await fsp.readFile(path.join(extractDir, 'media/sample-random-blob.bin'));
    assert.equal(sha256(extractedBin), sha256(binaryPayload));

    // 4. Lossless join -> single .img, then re-split with unaligned shard size (192 KiB)
    const joinedPath = path.join(tmp, 'joined.img');
    await joinContainer({ inputDir: shardDir, outputPath: joinedPath });
    const listJoined = await listVolume({ imagePath: joinedPath, passphrase: 'vault-alpha-key' });
    assert.equal(listJoined.entries.length, 2);

    const reshardDir = path.join(tmp, 'resharded_192k');
    const splitRes = await splitContainer({ inputPath: joinedPath, outputDir: reshardDir, shardSize: 192 * 1024 });
    assert.ok(splitRes.shardCount >= 4);
    const extractReshard = path.join(tmp, 'extracted_reshard');
    await extractVolume({ imagePath: reshardDir, passphrase: 'vault-alpha-key', outputDir: extractReshard });
    const extractedBin2 = await fsp.readFile(path.join(extractReshard, 'media/sample-random-blob.bin'));
    assert.equal(sha256(extractedBin2), sha256(binaryPayload));

    // 5. Export native .iso and validate with real OS tools (`file` and `bsdtar`)
    const isoPath = path.join(tmp, 'alpha.iso');
    const exp = await exportVolumeIso({
      imagePath: shardDir,
      passphrase: 'vault-alpha-key',
      outputIsoPath: isoPath,
    });
    assert.ok(exp.isoSize % 2048 === 0);

    const fileOut = execFileSync('file', [isoPath], { encoding: 'utf8' });
    assert.match(fileOut, /ISO 9660/, `file did not recognize ISO: ${fileOut}`);

    const tarList = execFileSync('bsdtar', ['-tf', isoPath], { encoding: 'utf8' });
    assert.match(tarList, /secret\/manifesto\.txt/);
    assert.match(tarList, /media\/sample-random-blob\.bin/);

    // Verify compressed volume 3 also exports cleanly to a valid ISO
    const iso3Path = path.join(tmp, 'beta.iso');
    await exportVolumeIso({
      imagePath: shardDir,
      passphrase: 'vault-beta-key',
      keyfile: keyfilePath,
      outputIsoPath: iso3Path,
    });
    const tarList3 = execFileSync('bsdtar', ['-tf', iso3Path], { encoding: 'utf8' });
    assert.match(tarList3, /Keys & Certs \(Final\)\.txt/);

    // 6. Live WebDAV mount test directly from encrypted shard directory (zero plaintext on disk)
    const vol = await openVolume({ imagePath: shardDir, passphrase: 'vault-alpha-key' });
    try {
      const iso = await vol.openIso();
      const davHandler = createWebDavHandler(iso);

      const opt = await invokeWebDav(davHandler, { method: 'OPTIONS', url: '/' });
      assert.equal(opt.status, 200);
      assert.equal(opt.headers['ms-author-via'], 'DAV');

      const prop = await invokeWebDav(davHandler, { method: 'PROPFIND', url: '/', headers: { Depth: '1' } });
      assert.equal(prop.status, 207);
      assert.match(prop.body.toString('utf8'), /secret/);
      assert.match(prop.body.toString('utf8'), /media/);

      const fullGet = await invokeWebDav(davHandler, { method: 'GET', url: '/secret/manifesto.txt' });
      assert.equal(fullGet.status, 200);
      assert.equal(fullGet.body.toString('utf8'), 'ALPHA SECRET CONTENT 42\n');

      // Partial range read (streaming seek directly over encrypted shards!)
      const rangeGet = await invokeWebDav(davHandler, {
        method: 'GET',
        url: '/media/sample-random-blob.bin',
        headers: { Range: 'bytes=100000-104095' },
      });
      assert.equal(rangeGet.status, 206);
      assert.equal(rangeGet.body.length, 4096);
      assert.equal(sha256(rangeGet.body), sha256(binaryPayload.subarray(100000, 104096)));

      // Read-only enforcement
      const putRes = await invokeWebDav(davHandler, { method: 'PUT', url: '/hack.txt' });
      assert.equal(putRes.status, 403);

      // 7. Live Linux NBD block device protocol test directly from encrypted shards
      const isoSrc = await vol.getIsoByteSource();
      const [clientSock, serverSock] = createSocketPair();
      attachNbdConnection(serverSock, isoSrc, { exportName: 'mirage' });

      const { pvdSector, writeErr } = await new Promise((resolve, reject) => {
        let buf = Buffer.alloc(0);
        let stage = 'greeting';
        let pvd = null;
        clientSock.on('error', reject);
        clientSock.on('data', (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          if (stage === 'greeting' && buf.length >= 18) {
            assert.equal(buf.readBigUInt64BE(0), 0x4e42444d41474943n); // NBDMAGIC
            assert.equal(buf.readBigUInt64BE(8), 0x49484156454f5054n); // IHAVEOPT
            buf = buf.subarray(18);
            const name = Buffer.from('mirage', 'utf8');
            const optData = Buffer.alloc(4 + name.length + 2);
            optData.writeUInt32BE(name.length, 0);
            name.copy(optData, 4);
            optData.writeUInt16BE(0, 4 + name.length);
            const req = Buffer.alloc(4 + 16 + optData.length);
            req.writeUInt32BE(3, 0);
            req.writeBigUInt64BE(0x49484156454f5054n, 4);
            req.writeUInt32BE(7, 12); // NBD_OPT_GO
            req.writeUInt32BE(optData.length, 16);
            optData.copy(req, 20);
            clientSock.write(req);
            stage = 'opt_replies';
          }
          if (stage === 'opt_replies') {
            while (buf.length >= 20) {
              const repType = buf.readUInt32BE(12);
              const repLen = buf.readUInt32BE(16);
              if (buf.length < 20 + repLen) break;
              buf = buf.subarray(20 + repLen);
              if (repType === 1) {
                const readReq = Buffer.alloc(28);
                readReq.writeUInt32BE(0x25609513, 0);
                readReq.writeUInt16BE(0, 4);
                readReq.writeUInt16BE(0, 6); // NBD_CMD_READ
                readReq.writeBigUInt64BE(12345n, 8);
                readReq.writeBigUInt64BE(32768n, 16); // ISO sector 16 (PVD)
                readReq.writeUInt32BE(2048, 24);
                clientSock.write(readReq);
                stage = 'read_reply';
                break;
              }
            }
          }
          if (stage === 'read_reply' && buf.length >= 16 + 2048) {
            assert.equal(buf.readUInt32BE(0), 0x67446698);
            assert.equal(buf.readUInt32BE(4), 0);
            assert.equal(buf.readBigUInt64BE(8), 12345n);
            pvd = Buffer.from(buf.subarray(16, 16 + 2048));
            buf = buf.subarray(16 + 2048);

            // Also verify NBD_CMD_WRITE returns EROFS (30)
            const writeReq = Buffer.alloc(28 + 4);
            writeReq.writeUInt32BE(0x25609513, 0);
            writeReq.writeUInt16BE(0, 4);
            writeReq.writeUInt16BE(1, 6); // NBD_CMD_WRITE
            writeReq.writeBigUInt64BE(99999n, 8);
            writeReq.writeBigUInt64BE(0n, 16);
            writeReq.writeUInt32BE(4, 24);
            clientSock.write(writeReq);
            stage = 'write_reply';
          }
          if (stage === 'write_reply' && buf.length >= 16) {
            assert.equal(buf.readUInt32BE(0), 0x67446698);
            const err = buf.readUInt32BE(4);
            assert.equal(buf.readBigUInt64BE(8), 99999n);
            clientSock.end();
            resolve({ pvdSector: pvd, writeErr: err });
          }
        });
      });

      assert.equal(pvdSector[0], 1);
      assert.equal(pvdSector.toString('ascii', 1, 6), 'CD001');
      assert.equal(writeErr, 30); // EROFS
    } finally {
      await vol.close();
    }

    // 8. BitTorrent .torrent generation on sharded directory
    const torrentPath = path.join(tmp, 'release.torrent');
    const tor = await createTorrent({
      targetPath: shardDir,
      outputPath: torrentPath,
      trackers: ['udp://tracker.opentrackr.org:1337/announce'],
      comment: 'Mirage sharded image test',
    });
    assert.match(tor.infoHash, /^[0-9a-f]{40}$/);
    assert.match(tor.magnetUri, new RegExp(`^magnet:\\?xt=urn:btih:${tor.infoHash}`));
    assert.equal(tor.fileCount, created.shardCount);
    const torBytes = await fsp.readFile(torrentPath);
    assert.ok(torBytes.length > 100);

    // 9. Tamper detection: flip 1 bit inside an encrypted data block of the joined image
    const tamperedPath = path.join(tmp, 'tampered.img');
    await fsp.copyFile(joinedPath, tamperedPath);
    const volCheck = await openVolume({ imagePath: tamperedPath, passphrase: 'vault-alpha-key' });
    const targetPhysId = volCheck.dataBlockIds[0];
    await volCheck.close();

    const fh = await fsp.open(tamperedPath, 'r+');
    const flipOff = 65536 + targetPhysId * 65536 + 100;
    const b = Buffer.alloc(1);
    await fh.read(b, 0, 1, flipOff);
    b[0] ^= 0x01;
    await fh.write(b, 0, 1, flipOff);
    await fh.close();

    await assert.rejects(
      () => extractVolume({ imagePath: tamperedPath, passphrase: 'vault-alpha-key', outputDir: path.join(tmp, 't_out') }),
      /Unsupported state or unable to authenticate data/,
    );
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('browser unlock.html pure-JS scrypt matches Node OpenSSL scryptSync bit-for-bit', async () => {
  const html = await fsp.readFile(path.join(PROJECT_ROOT, 'web', 'unlock.html'), 'utf8');
  const match = html.match(/const SCRYPT_WORKER_SRC = `([\s\S]*?)`;/);
  assert.ok(match, 'Could not find SCRYPT_WORKER_SRC in web/unlock.html');

  // Execute the exact worker code in an isolated harness with WebCrypto
  const workerSrc = match[1];
  const fn = new Function('self', 'crypto', `${workerSrc}; return self.onmessage;`);
  let resultPromise;
  let resolveRes;
  resultPromise = new Promise((r) => {
    resolveRes = r;
  });
  const fakeSelf = {
    postMessage: (msg) => resolveRes(msg),
  };
  const onmessage = fn(fakeSelf, crypto.webcrypto);

  const pass = 'test-browser-parity-passphrase!';
  const salt = crypto.randomBytes(32);
  await onmessage({
    data: {
      secret: new TextEncoder().encode(pass),
      salt: new Uint8Array(salt),
      N: SCRYPT_N,
      r: SCRYPT_R,
      p: SCRYPT_P,
      dkLen: 32,
    },
  });

  const browserRes = await resultPromise;
  assert.equal(browserRes.ok, true, browserRes.error);
  const browserKey = Buffer.from(browserRes.dk);
  const nativeKey = deriveMasterKey(pass, salt);
  assert.equal(browserKey.toString('hex'), nativeKey.toString('hex'));
});

test('multi-key loading: load all keys at once, deduplicate shared-volume keys, unified WebDAV, and combined ISO', async () => {
  const tmp = await makeTempDir();
  try {
    const shardDir = path.join(tmp, 'multi_shards');
    await createContainer({
      outputPath: shardDir,
      shardSize: '256K',
      volumes: [
        {
          passphrase: 'key-public',
          label: 'PUBLIC',
          files: [{ relPath: 'readme.txt', data: 'public data\n' }],
        },
        {
          // Two independent decryption keys unlocking the SAME volume (zero block duplication)
          passphrases: ['key-alice', 'key-bob'],
          label: 'SHARED',
          files: [{ relPath: 'team/notes.txt', data: 'shared by alice and bob\n' }],
        },
        {
          passphrase: 'key-secret',
          label: 'SECRET',
          files: [{ relPath: 'vault/top.txt', data: 'top secret payload\n' }],
        },
      ],
    });

    // Load ALL keys at once (including both Alice & Bob for SHARED + an unmatched key)
    const session = await openVolumes({
      imagePath: shardDir,
      keys: ['key-public', 'key-alice', 'key-bob', 'key-secret', 'key-does-not-exist'],
    });
    try {
      assert.equal(session.volumes.length, 3);
      assert.equal(session.duplicateKeyMatches, 1);
      assert.equal(session.unmatchedCount, 1);
      assert.deepEqual(
        session.volumes.map((v) => v.label),
        ['PUBLIC', 'SHARED', 'SECRET'],
      );

      // 1. Unified WebDAV mount (separate top-level folder per volume)
      const unifiedView = await session.openUnifiedIsoView({ merge: false });
      const dav = createWebDavHandler(unifiedView);

      const rootProp = await invokeWebDav(dav, { method: 'PROPFIND', url: '/', headers: { Depth: '1' } });
      assert.equal(rootProp.status, 207);
      const xml = rootProp.body.toString('utf8');
      assert.match(xml, /\/PUBLIC\//);
      assert.match(xml, /\/SHARED\//);
      assert.match(xml, /\/SECRET\//);

      const f1 = await invokeWebDav(dav, { method: 'GET', url: '/SHARED/team/notes.txt' });
      assert.equal(f1.status, 200);
      assert.equal(f1.body.toString('utf8'), 'shared by alice and bob\n');

      const f2 = await invokeWebDav(dav, { method: 'GET', url: '/SECRET/vault/top.txt' });
      assert.equal(f2.status, 200);
      assert.equal(f2.body.toString('utf8'), 'top secret payload\n');

      // 2. Merged overlay WebDAV view (--merge)
      const mergedView = await session.openUnifiedIsoView({ merge: true });
      const mergedDav = createWebDavHandler(mergedView);
      const mergedFile = await invokeWebDav(mergedDav, { method: 'GET', url: '/team/notes.txt' });
      assert.equal(mergedFile.status, 200);
      assert.equal(mergedFile.body.toString('utf8'), 'shared by alice and bob\n');
    } finally {
      await session.close();
    }

    // 3. Export ALL unlocked volumes into a SINGLE combined mountable .iso
    const combinedIso = path.join(tmp, 'all_unlocked.iso');
    const comb = await exportCombinedIso({
      imagePath: shardDir,
      keys: ['key-public', 'key-bob', 'key-secret'],
      outputIsoPath: combinedIso,
    });
    assert.equal(comb.volumeCount, 3);
    assert.equal(comb.fileCount, 3);

    const tarList = execFileSync('bsdtar', ['-tf', combinedIso], { encoding: 'utf8' });
    assert.match(tarList, /PUBLIC\/readme\.txt/);
    assert.match(tarList, /SHARED\/team\/notes\.txt/);
    assert.match(tarList, /SECRET\/vault\/top\.txt/);
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('polyglot unencrypted public ISO region + hidden encrypted volumes (sharded & single .iso)', async () => {
  const tmp = await makeTempDir();
  try {
    const polyIso = path.join(tmp, 'release.iso');
    const created = await createContainer({
      outputPath: polyIso,
      publicLabel: 'INFO',
      publicFiles: [
        { relPath: 'README.txt', data: 'Welcome! This region is unencrypted.\n' },
        { relPath: 'docs/description.md', data: '# Volume Description\nPublic release notes.\n' },
      ],
      volumes: [
        {
          passphrase: 'keyA',
          label: 'VOL_A',
          files: [{ relPath: 'a/alpha.txt', data: 'Secret A\n' }],
        },
        {
          passphrase: 'keyB',
          label: 'VOL_B',
          files: [{ relPath: 'b/beta.txt', data: 'Secret B\n' }],
        },
      ],
    });

    assert.equal(created.hasPublicRegion, true);
    assert.ok(created.publicIsoSize > 0);
    assert.ok(created.mirageBaseOffset >= created.publicIsoSize);
    assert.equal(created.mirageBaseOffset % 65536, 0);

    // 1. OS tools (`file`, `bsdtar`, `xorriso`) mount/read release.iso natively showing ONLY public files!
    const fileOut = execFileSync('file', [polyIso], { encoding: 'utf8' });
    assert.match(fileOut, /ISO 9660/);
    const bsdtarOut = execFileSync('bsdtar', ['-tf', polyIso], { encoding: 'utf8' });
    assert.match(bsdtarOut, /README\.txt/);
    assert.match(bsdtarOut, /docs\/description\.md/);
    assert.doesNotMatch(bsdtarOut, /alpha\.txt/);
    assert.doesNotMatch(bsdtarOut, /beta\.txt/);

    // 2. Hidden region audit passes uniform randomness & zero leaked secret strings
    const audit = await auditContainer(polyIso, ['MRG1', 'MFS1', 'CD001', 'Secret A', 'Secret B', 'alpha.txt', 'beta.txt']);
    assert.equal(audit.hasPublicRegion, true);
    assert.equal(audit.passesRandomnessCheck, true, `Audit failed: ${JSON.stringify(audit)}`);

    // 3. Split polyglot .iso into uniform shards and verify keyless vs 1-key vs 2-key vs wrong-key behavior
    const shardDir = path.join(tmp, 'poly_shards');
    await splitContainer({ inputPath: polyIso, outputDir: shardDir, shardSize: 256 * 1024 });

    // No keys -> opens ONLY public unencrypted region
    const noKeySess = await openVolumes({ imagePath: shardDir, keys: [] });
    try {
      assert.ok(noKeySess.publicIso);
      assert.equal(noKeySess.volumes.length, 0);
      const view = await noKeySess.openUnifiedIsoView();
      const dav = createWebDavHandler(view);
      const r = await invokeWebDav(dav, { method: 'GET', url: '/README.txt' });
      assert.equal(r.status, 200);
      assert.equal(r.body.toString('utf8'), 'Welcome! This region is unencrypted.\n');
    } finally {
      await noKeySess.close();
    }

    // Wrong key -> public region still visible (unmatchedCount=1), 0 hidden volumes unlocked
    const wrongKeySess = await openVolumes({ imagePath: shardDir, keys: ['wrong-key'] });
    try {
      assert.ok(wrongKeySess.publicIso);
      assert.equal(wrongKeySess.volumes.length, 0);
      assert.equal(wrongKeySess.unmatchedCount, 1);
    } finally {
      await wrongKeySess.close();
    }

    // Both keys -> public region + VOL_A + VOL_B all mounted together!
    const bothSess = await openVolumes({ imagePath: shardDir, keys: ['keyA', 'keyB'] });
    try {
      assert.ok(bothSess.publicIso);
      assert.equal(bothSess.volumes.length, 2);
      const view = await bothSess.openUnifiedIsoView({ merge: false });
      const dav = createWebDavHandler(view);
      const prop = await invokeWebDav(dav, { method: 'PROPFIND', url: '/', headers: { Depth: '1' } });
      const xml = prop.body.toString('utf8');
      assert.match(xml, /\/INFO\//);
      assert.match(xml, /\/VOL_A\//);
      assert.match(xml, /\/VOL_B\//);

      const getPub = await invokeWebDav(dav, { method: 'GET', url: '/INFO/README.txt' });
      const getA = await invokeWebDav(dav, { method: 'GET', url: '/VOL_A/a/alpha.txt' });
      const getB = await invokeWebDav(dav, { method: 'GET', url: '/VOL_B/b/beta.txt' });
      assert.equal(getPub.body.toString('utf8'), 'Welcome! This region is unencrypted.\n');
      assert.equal(getA.body.toString('utf8'), 'Secret A\n');
      assert.equal(getB.body.toString('utf8'), 'Secret B\n');
    } finally {
      await bothSess.close();
    }
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('file-level overlay patch shards: add, modify, whiteout-delete, re-add across public and per-key volumes', async () => {
  const tmp = await makeTempDir();
  try {
    // Base directories (v1)
    const pubV1 = path.join(tmp, 'pub_v1');
    const aV1 = path.join(tmp, 'a_v1');
    const bV1 = path.join(tmp, 'b_v1');
    await fsp.mkdir(path.join(aV1, 'docs'), { recursive: true });
    await fsp.mkdir(pubV1, { recursive: true });
    await fsp.mkdir(bV1, { recursive: true });
    await fsp.writeFile(path.join(pubV1, 'README.txt'), 'Release v1.0\n');
    await fsp.writeFile(path.join(aV1, 'docs/alpha.txt'), 'Alpha v1\n');
    await fsp.writeFile(path.join(aV1, 'docs/obsolete.txt'), 'Will be removed in patch 1\n');
    await fsp.writeFile(path.join(bV1, 'beta.txt'), 'Beta v1\n');

    // Pack immutable base shards
    const baseShards = path.join(tmp, 'base_shards');
    await createContainer({
      outputPath: baseShards,
      shardSize: '256K',
      publicPath: pubV1,
      publicLabel: 'INFO',
      volumes: [
        { passphrase: 'keyA', inputPath: aV1, label: 'VOL_A' },
        { passphrase: 'keyB', inputPath: bV1, label: 'VOL_B' },
      ],
    });

    // v2 directories (patch 1: update README, modify alpha, add new.txt, delete obsolete.txt)
    const pubV2 = path.join(tmp, 'pub_v2');
    const aV2 = path.join(tmp, 'a_v2');
    await fsp.mkdir(pubV2, { recursive: true });
    await fsp.mkdir(path.join(aV2, 'docs'), { recursive: true });
    await fsp.writeFile(path.join(pubV2, 'README.txt'), 'Release v1.1 (patched!)\n');
    await fsp.writeFile(path.join(aV2, 'docs/alpha.txt'), 'Alpha v2 (updated)\n');
    await fsp.writeFile(path.join(aV2, 'docs/new.txt'), 'Brand new file in patch 1\n');

    const patch1Path = path.join(tmp, 'patch_01.img');
    const p1 = await createFilePatchContainer({
      outputPath: patch1Path,
      publicDiff: { baseDir: pubV1, newDir: pubV2, label: 'INFO' },
      volumeDiffs: [{ passphrase: 'keyA', baseDir: aV1, newDir: aV2, label: 'VOL_A' }],
    });
    assert.equal(p1.diffSummaries[0].added, 1);
    assert.equal(p1.diffSummaries[0].modified, 1);
    assert.equal(p1.diffSummaries[0].deleted, 1);

    // v3 directories (patch 2: re-add obsolete.txt + update beta.txt)
    const aV3 = path.join(tmp, 'a_v3');
    const bV2 = path.join(tmp, 'b_v2');
    await fsp.mkdir(path.join(aV3, 'docs'), { recursive: true });
    await fsp.mkdir(bV2, { recursive: true });
    await fsp.writeFile(path.join(aV3, 'docs/alpha.txt'), 'Alpha v2 (updated)\n');
    await fsp.writeFile(path.join(aV3, 'docs/new.txt'), 'Brand new file in patch 1\n');
    await fsp.writeFile(path.join(aV3, 'docs/obsolete.txt'), 'Resurrected in patch 2!\n');
    await fsp.writeFile(path.join(bV2, 'beta.txt'), 'Beta v2\n');

    const patch2Path = path.join(tmp, 'patch_02.img');
    await createFilePatchContainer({
      outputPath: patch2Path,
      volumeDiffs: [
        { passphrase: 'keyA', baseDir: aV2, newDir: aV3, label: 'VOL_A' },
        { passphrase: 'keyB', baseDir: bV1, newDir: bV2, label: 'VOL_B' },
      ],
    });

    // Apply patch 1 only with both keys
    const sess1 = await openPatchedSession({
      imagePath: baseShards,
      patchPaths: [patch1Path],
      keys: ['keyA', 'keyB'],
    });
    try {
      const view = await sess1.openUnifiedIsoView({ merge: false });
      const dav = createWebDavHandler(view);

      // Updated public README
      const rPub = await invokeWebDav(dav, { method: 'GET', url: '/INFO/README.txt' });
      assert.equal(rPub.body.toString('utf8'), 'Release v1.1 (patched!)\n');

      // Updated & added files in VOL_A
      const rAlpha = await invokeWebDav(dav, { method: 'GET', url: '/VOL_A/docs/alpha.txt' });
      assert.equal(rAlpha.body.toString('utf8'), 'Alpha v2 (updated)\n');
      const rNew = await invokeWebDav(dav, { method: 'GET', url: '/VOL_A/docs/new.txt' });
      assert.equal(rNew.body.toString('utf8'), 'Brand new file in patch 1\n');

      // Deleted file must return 404, and .mirage-whiteouts.json must be hidden (404)
      const rDel = await invokeWebDav(dav, { method: 'GET', url: '/VOL_A/docs/obsolete.txt' });
      assert.equal(rDel.status, 404);
      const rWo = await invokeWebDav(dav, { method: 'GET', url: '/VOL_A/.mirage-whiteouts.json' });
      assert.equal(rWo.status, 404);

      // VOL_B untouched by patch 1
      const rBeta = await invokeWebDav(dav, { method: 'GET', url: '/VOL_B/beta.txt' });
      assert.equal(rBeta.body.toString('utf8'), 'Beta v1\n');
    } finally {
      await sess1.close();
    }

    // Stack patch 1 + patch 2 -> obsolete.txt resurrected, beta.txt updated!
    const sess2 = await openPatchedSession({
      imagePath: baseShards,
      patchPaths: [patch1Path, patch2Path],
      keys: ['keyA', 'keyB'],
    });
    try {
      const view = await sess2.openUnifiedIsoView({ merge: false });
      const dav = createWebDavHandler(view);
      const rRes = await invokeWebDav(dav, { method: 'GET', url: '/VOL_A/docs/obsolete.txt' });
      assert.equal(rRes.status, 200);
      assert.equal(rRes.body.toString('utf8'), 'Resurrected in patch 2!\n');

      const rBeta2 = await invokeWebDav(dav, { method: 'GET', url: '/VOL_B/beta.txt' });
      assert.equal(rBeta2.body.toString('utf8'), 'Beta v2\n');
    } finally {
      await sess2.close();
    }

    // Combined ISO export with both patches applied
    const outIso = path.join(tmp, 'patched_combined.iso');
    await exportCombinedIso({
      imagePath: baseShards,
      patchPaths: [patch1Path, patch2Path],
      keys: ['keyA', 'keyB'],
      outputIsoPath: outIso,
    });
    const tarOut = execFileSync('bsdtar', ['-tf', outIso], { encoding: 'utf8' });
    assert.match(tarOut, /VOL_A\/docs\/new\.txt/);
    assert.match(tarOut, /VOL_A\/docs\/obsolete\.txt/);
    assert.doesNotMatch(tarOut, /mirage-whiteouts/);
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('block-level binary ISO diff patch (MBP1): bit-exact Linux ISO update over shards, WebDAV, and NBD', async () => {
  const tmp = await makeTempDir();
  try {
    // Simulate a 512 KiB Linux squashfs image where only 8 KiB changes in v2
    const squashV1 = crypto.randomBytes(512 * 1024);
    const squashV2 = Buffer.from(squashV1);
    crypto.randomBytes(8192).copy(squashV2, 200 * 1024); // modify 8 KiB in the middle!

    const writePlan = async (plan, dest) => {
      const chunks = [];
      for await (const c of plan.streamBytes()) chunks.push(c);
      const buf = Buffer.concat(chunks);
      await fsp.writeFile(dest, buf);
      return buf;
    };

    const isoV1Path = path.join(tmp, 'linux_v1.iso');
    const isoV2Path = path.join(tmp, 'linux_v2.iso');

    await writePlan(
      planIsoImage(
        [
          { relPath: 'live/filesystem.squashfs', data: squashV1, size: squashV1.length, mtimeMs: 1700000000000, mode: 0o644 },
          { relPath: 'boot/grub.cfg', data: Buffer.from('set default=0\n'), size: 14, mtimeMs: 1700000000000, mode: 0o644 },
        ],
        { label: 'LINUX_LIVE' },
      ),
      isoV1Path,
    );

    const isoV2Buf = await writePlan(
      planIsoImage(
        [
          { relPath: 'live/filesystem.squashfs', data: squashV2, size: squashV2.length, mtimeMs: 1700000000000, mode: 0o644 },
          { relPath: 'boot/grub.cfg', data: Buffer.from('set default=1\n# v2\n'), size: 19, mtimeMs: 1700000000000, mode: 0o644 },
          { relPath: 'CHANGELOG.txt', data: Buffer.from('Kernel security update v2\n'), size: 26, mtimeMs: 1700000000000, mode: 0o644 },
        ],
        { label: 'LINUX_LIVE' },
      ),
      isoV2Path,
    );

    // Pack base v1 Linux ISO into sharded Mirage container
    const baseShards = path.join(tmp, 'linux_base_shards');
    await createContainer({
      outputPath: baseShards,
      shardSize: '256K',
      volumes: [{ passphrase: 'linux-key', inputPath: isoV1Path, rawIso: true, label: 'LINUX_LIVE' }],
    });

    // Build sparse binary delta patch container (MBP1)
    const patchImg = path.join(tmp, 'linux_update_v2.img');
    const diffRes = await createBlockPatchContainer({
      outputPath: patchImg,
      isoDiffs: [
        { passphrase: 'linux-key', baseIsoPath: isoV1Path, newIsoPath: isoV2Path, label: 'LINUX_LIVE', chunkSize: 2048 },
      ],
    });
    // Only a tiny fraction of the 512+ KiB ISO changed!
    assert.ok(diffRes.diffSummaries[0].changedBytes < 64 * 1024);

    // Open base shards + binary patch on-the-fly
    const sess = await openPatchedSession({
      imagePath: baseShards,
      patchPaths: [patchImg],
      keys: ['linux-key'],
      includePublic: false,
    });
    try {
      const vol = sess.volumes[0];
      assert.equal(vol.blockPatchCount, 1);

      // 1. Reconstruct full ISO stream and verify 100% BIT-FOR-BIT SHA-256 match with linux_v2.iso!
      const rebuiltChunks = [];
      for await (const c of vol.streamRawIsoBytes()) rebuiltChunks.push(c);
      const rebuiltBuf = Buffer.concat(rebuiltChunks);
      assert.equal(rebuiltBuf.length, isoV2Buf.length);
      assert.equal(sha256(rebuiltBuf), sha256(isoV2Buf));

      // 2. Live WebDAV directly serves v2 files (CHANGELOG.txt + exact v2 squashfs!)
      const iso = await vol.openIso();
      const dav = createWebDavHandler(iso);
      const cl = await invokeWebDav(dav, { method: 'GET', url: '/CHANGELOG.txt' });
      assert.equal(cl.status, 200);
      assert.equal(cl.body.toString('utf8'), 'Kernel security update v2\n');

      const sq = await invokeWebDav(dav, { method: 'GET', url: '/live/filesystem.squashfs' });
      assert.equal(sq.status, 200);
      assert.equal(sha256(sq.body), sha256(squashV2));

      // 3. Live Linux NBD reads patched ISO sector 16 directly from patched byte source!
      const nbdSrc = await vol.getIsoByteSource();
      assert.equal(nbdSrc.totalSize, isoV2Buf.length);
      const sector16 = await nbdSrc.readRange(16 * 2048, 2048);
      assert.equal(sha256(sector16), sha256(isoV2Buf.subarray(16 * 2048, 17 * 2048)));
    } finally {
      await sess.close();
    }
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('Reed-Solomon parity shards: survive 2 deleted shards AND auto-locate silent single-shard corruption', async () => {
  const tmp = await makeTempDir();
  try {
    const shardDir = path.join(tmp, 'rs_shards');
    const created = await createContainer({
      outputPath: shardDir,
      shardSize: '256K',
      parityCount: 2,
      volumes: [
        {
          passphrase: 'rs-key',
          label: 'RESILIENT',
          files: [{ relPath: 'payload.bin', data: crypto.randomBytes(300_000) }],
        },
      ],
    });
    const k = created.shardCount;
    assert.ok(k >= 3, `expected >= 3 data shards, got ${k}`);
    assert.equal(created.parityCount, 2);

    // Parity shards must ALSO look indistinguishable from uniform random noise
    const audit = await auditContainer(shardDir);
    assert.equal(audit.passesRandomnessCheck, true);

    const shard0Path = path.join(shardDir, '0000.img');
    const shard2Path = path.join(shardDir, '0002.img');
    const orig0Hash = sha256(await fsp.readFile(shard0Path));
    const orig2Hash = sha256(await fsp.readFile(shard2Path));

    // Verify healthy parity
    const v0 = await verifyParityShards({ shardsDir: shardDir, dataShards: k, parityShards: 2 });
    assert.equal(v0.ok, true);

    // 1. Delete TWO data shards (including shard 0 with the header!) and reconstruct byte-for-byte
    await fsp.unlink(shard0Path);
    await fsp.unlink(shard2Path);

    const vMissing = await verifyParityShards({ shardsDir: shardDir, dataShards: k, parityShards: 2 });
    assert.equal(vMissing.ok, false);
    assert.equal(vMissing.repairable, true);
    assert.deepEqual(vMissing.missing, [0, 2]);

    const rep1 = await repairShards({ shardsDir: shardDir, dataShards: k, parityShards: 2 });
    assert.equal(rep1.repaired.length, 2);
    assert.equal(sha256(await fsp.readFile(shard0Path)), orig0Hash);
    assert.equal(sha256(await fsp.readFile(shard2Path)), orig2Hash);

    // 2. Silently corrupt 1 byte inside shard 1 (without telling repair which shard is bad!)
    const shard1Path = path.join(shardDir, '0001.img');
    const orig1Hash = sha256(await fsp.readFile(shard1Path));
    const fh = await fsp.open(shard1Path, 'r+');
    const b = Buffer.alloc(1);
    await fh.read(b, 0, 1, 70000);
    b[0] ^= 0xff;
    await fh.write(b, 0, 1, 70000);
    await fh.close();

    // Auto-localize & repair shard 1!
    const rep2 = await repairShards({ shardsDir: shardDir, dataShards: k, parityShards: 2 });
    assert.deepEqual(
      rep2.repaired.map((r) => r.index),
      [1],
    );
    assert.equal(sha256(await fsp.readFile(shard1Path)), orig1Hash);

    // Verify repaired shards still unlock cleanly
    const listed = await listVolume({ imagePath: shardDir, passphrase: 'rs-key' });
    assert.equal(listed.entries.length, 1);
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('Ed25519 publisher signing: verifies authentic volumes & patches, rejects forged/unsigned patches, zero cleartext leak', async () => {
  const tmp = await makeTempDir();
  try {
    const pubKeys = await generateSigningKeypair({ outputPrefix: path.join(tmp, 'publisher') });
    const rogueKeys = await generateSigningKeypair({ outputPrefix: path.join(tmp, 'attacker') });

    const dirV1 = path.join(tmp, 'v1');
    const dirV2 = path.join(tmp, 'v2');
    await fsp.mkdir(dirV1, { recursive: true });
    await fsp.mkdir(dirV2, { recursive: true });
    await fsp.writeFile(path.join(dirV1, 'app.txt'), 'v1 authentic\n');
    await fsp.writeFile(path.join(dirV2, 'app.txt'), 'v2 authentic\n');

    const baseImg = path.join(tmp, 'base_signed.img');
    await createContainer({
      outputPath: baseImg,
      signPrivateKey: pubKeys.privateKeyPath,
      volumes: [{ passphrase: 'shared-key', inputPath: dirV1, label: 'APP' }],
    });

    // Ensure 'MSIG' signature magic is NOT leaked anywhere in raw ciphertext!
    const audit = await auditContainer(baseImg, ['MRG1', 'MSIG', 'CD001', 'BEGIN PUBLIC KEY']);
    assert.equal(audit.passesRandomnessCheck, true);

    // Authentic signed patch passes verification
    const goodPatch = path.join(tmp, 'good_patch.img');
    await createFilePatchContainer({
      outputPath: goodPatch,
      signPrivateKey: pubKeys.privateKeyPath,
      volumeDiffs: [{ passphrase: 'shared-key', baseDir: dirV1, newDir: dirV2, label: 'APP' }],
    });

    const okSess = await openPatchedSession({
      imagePath: baseImg,
      patchPaths: [goodPatch],
      keys: ['shared-key'],
      verifyPublicKey: pubKeys.publicKeyPath,
    });
    try {
      const iso = await okSess.volumes[0].openIso();
      const files = await iso.listAllFiles();
      assert.equal(files.length, 1);
    } finally {
      await okSess.close();
    }

    // Forged patch signed by a rogue key (even though attacker knows 'shared-key'!) MUST fail verification!
    const roguePatch = path.join(tmp, 'rogue_patch.img');
    await createFilePatchContainer({
      outputPath: roguePatch,
      signPrivateKey: rogueKeys.privateKeyPath,
      volumeDiffs: [{ passphrase: 'shared-key', baseDir: dirV1, newDir: dirV2, label: 'APP' }],
    });

    await assert.rejects(
      () =>
        openPatchedSession({
          imagePath: baseImg,
          patchPaths: [roguePatch],
          keys: ['shared-key'],
          verifyPublicKey: pubKeys.publicKeyPath,
        }),
      /Signature verification failed/,
    );

    // Unsigned patch MUST fail verification when --verify-pub is provided!
    const unsignedPatch = path.join(tmp, 'unsigned_patch.img');
    await createFilePatchContainer({
      outputPath: unsignedPatch,
      volumeDiffs: [{ passphrase: 'shared-key', baseDir: dirV1, newDir: dirV2, label: 'APP' }],
    });
    await assert.rejects(
      () =>
        openPatchedSession({
          imagePath: baseImg,
          patchPaths: [unsignedPatch],
          keys: ['shared-key'],
          verifyPublicKey: pubKeys.publicKeyPath,
        }),
      /Signature verification failed/,
    );
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('64 KiB header-override key rotation revokes old keys and activates new keys without touching base shards', async () => {
  const tmp = await makeTempDir();
  try {
    const baseShards = path.join(tmp, 'rot_shards');
    await createContainer({
      outputPath: baseShards,
      shardSize: '256K',
      volumes: [
        { passphrase: 'old-key-a', label: 'VOL_A', files: [{ relPath: 'a.txt', data: 'Secret A\n' }] },
        { passphrase: 'old-key-b', label: 'VOL_B', files: [{ relPath: 'b.txt', data: 'Secret B\n' }] },
      ],
    });

    // Rotate VOL_A to two new keys ('new-key-a1', 'new-key-a2') and REVOKE VOL_B completely!
    const hdrV2 = path.join(tmp, 'header_v2.img');
    const rot = await rotateHeader({
      imagePath: baseShards,
      outputHeaderPath: hdrV2,
      updates: [{ oldPassphrase: 'old-key-a', newKeys: ['new-key-a1', 'new-key-a2'] }],
    });
    assert.equal(rot.size, 65536);
    assert.equal(rot.activeSlots, 2);

    // With header_v2.img: old-key-a and old-key-b BOTH fail!
    await assert.rejects(
      () => openVolumes({ imagePath: baseShards, keys: ['old-key-a'], headerOverridePath: hdrV2 }),
      /No matching volume/,
    );
    await assert.rejects(
      () => openVolumes({ imagePath: baseShards, keys: ['old-key-b'], headerOverridePath: hdrV2 }),
      /No matching volume/,
    );

    // With header_v2.img: new-key-a2 unlocks VOL_A cleanly directly from the untouched base shards!
    const sess = await openPatchedSession({
      imagePath: baseShards,
      keys: ['new-key-a2'],
      headerOverridePath: hdrV2,
    });
    try {
      const iso = await sess.volumes[0].openIso();
      const node = await iso.resolvePath('a.txt');
      const data = await iso.readFileRange(node, 0, node.size);
      assert.equal(data.toString('utf8'), 'Secret A\n');
    } finally {
      await sess.close();
    }
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('auto-mount helper chooses temp dir cleanly and securely wipes staged file', async () => {
  const tmp = await makeTempDir();
  try {
    const info = await chooseTempIsoDir();
    assert.ok(typeof info.dir === 'string' && info.dir.length > 0);
    const f = path.join(tmp, 'staged.iso');
    await fsp.writeFile(f, Buffer.from('SENSITIVE PLAINTEXT'));
    await secureDeleteFile(f);
    await assert.rejects(() => fsp.stat(f));
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('mirage1 key tokens (with pinned Ed25519 pubkey) and encrypted MKR1 keyring CRUD + auto-verification', async () => {
  const tmp = await makeTempDir();
  try {
    const pubKeys = await generateSigningKeypair({ outputPrefix: path.join(tmp, 'pub') });
    const rogueKeys = await generateSigningKeypair({ outputPrefix: path.join(tmp, 'rogue') });
    const kfBytes = crypto.randomBytes(48);

    // 1. Generate a mirage1: token with random 256-bit secret + embedded keyfile + pinned Ed25519 pubkey
    const tokenA = await generateKeyToken({
      keyfile: kfBytes,
      signPrivateKey: pubKeys.privateKeyPath,
      label: 'VAULT_A',
    });
    assert.ok(tokenA.startsWith('mirage1:'));
    const parsedA = parseKeyToken(tokenA);
    assert.equal(parsedA.label, 'VAULT_A');
    assert.equal(parsedA.keyfileBytes.length, 48);
    assert.equal(parsedA.pubFingerprint, pubKeys.fingerprint);

    const tokenB = await generateKeyToken({ label: 'VAULT_B' });

    // 2. Pack signed container using tokenA and tokenB directly!
    const shardDir = path.join(tmp, 'tok_shards');
    await createContainer({
      outputPath: shardDir,
      shardSize: '256K',
      signPrivateKey: pubKeys.privateKeyPath,
      volumes: [
        { passphrase: tokenA, label: 'VAULT_A', files: [{ relPath: 'a.txt', data: 'Token A secret\n' }] },
        { passphrase: tokenB, label: 'VAULT_B', files: [{ relPath: 'b.txt', data: 'Token B secret\n' }] },
      ],
    });

    // 3. Store both tokens in an encrypted MKR1 keyring
    const krPath = path.join(tmp, 'my.keyring');
    await initEncryptedKeyring(krPath, 'master-pass-123');
    assert.equal(await isEncryptedKeyringFile(krPath), true);

    await addToEncryptedKeyring(krPath, 'master-pass-123', { tokenOrPassphrase: tokenA });
    await addToEncryptedKeyring(krPath, 'master-pass-123', { tokenOrPassphrase: tokenB });

    // Wrong master passphrase fails cleanly
    await assert.rejects(() => loadEncryptedKeyring(krPath, 'wrong-master'), /Failed to unlock encrypted keyring/);

    const loaded = await loadEncryptedKeyring(krPath, 'master-pass-123');
    assert.equal(loaded.entries.length, 2);

    // 4. Open container using tokens from the encrypted keyring -> auto-verifies pinned Ed25519 pubkey!
    const sess = await openPatchedSession({
      imagePath: shardDir,
      keys: loaded.entries.map((e) => e.token),
    });
    try {
      assert.equal(sess.volumes.length, 2);
      const isoA = await sess.volumes[0].openIso();
      const node = await isoA.resolvePath('a.txt');
      assert.equal((await isoA.readFileRange(node, 0, node.size)).toString('utf8'), 'Token A secret\n');
    } finally {
      await sess.close();
    }

    // 5. Token with pinned pubkey MUST reject a container signed by a rogue key (even without --verify-pub!)
    const rogueImg = path.join(tmp, 'rogue_signed.img');
    await createContainer({
      outputPath: rogueImg,
      signPrivateKey: rogueKeys.privateKeyPath,
      volumes: [{ passphrase: tokenA, label: 'VAULT_A', files: [{ relPath: 'evil.txt', data: 'bad\n' }] }],
    });
    await assert.rejects(
      () => openPatchedSession({ imagePath: rogueImg, keys: [tokenA] }),
      /Signature verification failed/,
    );

    // 6. Remove entry from encrypted keyring
    const rem = await removeFromEncryptedKeyring(krPath, 'master-pass-123', 'VAULT_B');
    assert.equal(rem.removed.label, 'VAULT_B');
    assert.equal(rem.count, 1);
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('many-to-many key access matrix: Key A -> {V1, V2}, Key B -> {V2, V3}, Master -> {V1, V2, V3}, Wrong -> none', async () => {
  const tmp = await makeTempDir();
  try {
    const imgPath = path.join(tmp, 'matrix.img');
    await createContainer({
      outputPath: imgPath,
      volumes: [
        { passphrases: ['keyA', 'keyMaster'], label: 'VOL_1', files: [{ relPath: '1.txt', data: 'one\n' }] },
        { passphrases: ['keyA', 'keyB', 'keyMaster'], label: 'VOL_2', files: [{ relPath: '2.txt', data: 'two\n' }] },
        { passphrases: ['keyB', 'keyMaster'], label: 'VOL_3', files: [{ relPath: '3.txt', data: 'three\n' }] },
      ],
    });

    const sessA = await openVolumes({ imagePath: imgPath, keys: ['keyA'] });
    const sessB = await openVolumes({ imagePath: imgPath, keys: ['keyB'] });
    const sessM = await openVolumes({ imagePath: imgPath, keys: ['keyMaster'] });
    const sessAB = await openVolumes({ imagePath: imgPath, keys: ['keyA', 'keyB'] });
    try {
      assert.deepEqual(sessA.volumes.map((v) => v.label).sort(), ['VOL_1', 'VOL_2']);
      assert.deepEqual(sessB.volumes.map((v) => v.label).sort(), ['VOL_2', 'VOL_3']);
      assert.deepEqual(sessM.volumes.map((v) => v.label).sort(), ['VOL_1', 'VOL_2', 'VOL_3']);

      // VOL_2 points to the exact same encrypted data blocks under Key A and Key B (zero data duplication)
      const v2FromA = sessA.volumes.find((v) => v.label === 'VOL_2');
      const v2FromB = sessB.volumes.find((v) => v.label === 'VOL_2');
      assert.deepEqual(v2FromA.dataBlockIds, v2FromB.dataBlockIds);

      // Loading both Key A and Key B together deduplicates VOL_2 cleanly
      assert.deepEqual(sessAB.volumes.map((v) => v.label).sort(), ['VOL_1', 'VOL_2', 'VOL_3']);
      assert.equal(sessAB.duplicateKeyMatches, 1);
    } finally {
      await sessA.close();
      await sessB.close();
      await sessM.close();
      await sessAB.close();
    }

    await assert.rejects(
      () => openVolumes({ imagePath: imgPath, keys: ['keyWrong'] }),
      /No matching volume/,
    );
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});
