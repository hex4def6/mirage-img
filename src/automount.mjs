import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

/**
 * Pick the best temporary directory for staging an auto-mounted ISO:
 * On Linux, prefers RAM-backed `/dev/shm` so plaintext never touches physical disk.
 */
export async function chooseTempIsoDir(platform = process.platform) {
  if (platform === 'linux') {
    try {
      await fsp.access('/dev/shm', fs.constants.W_OK | fs.constants.R_OK);
      return { dir: '/dev/shm', isRamDisk: true };
    } catch {
      // fall through to os.tmpdir()
    }
  }
  return { dir: os.tmpdir(), isRamDisk: false };
}

/**
 * Overwrite a file with zero bytes and unlink it so staged plaintext doesn't linger.
 */
export async function secureDeleteFile(filePath) {
  try {
    const st = await fsp.stat(filePath);
    const fh = await fsp.open(filePath, 'r+');
    try {
      const zeroBuf = Buffer.alloc(Math.min(st.size, 1024 * 1024), 0);
      let off = 0;
      while (off < st.size) {
        const take = Math.min(zeroBuf.length, st.size - off);
        await fh.write(zeroBuf, 0, take, off);
        off += take;
      }
      await fh.sync().catch(() => {});
    } finally {
      await fh.close();
    }
  } catch {
    // file may already be gone
  }
  await fsp.unlink(filePath).catch(() => {});
}

/**
 * Stage an async iterable of ISO bytes to a mode-0600 temporary `.iso` file and natively mount it
 * via OS tools (zero extra drivers, zero 50 MB WebDAV limit!):
 *  - Windows: PowerShell `Mount-DiskImage` / `Dismount-DiskImage`
 *  - Linux:   rootless `udisksctl loop-setup` + `udisksctl mount` (backed by `/dev/shm` RAM disk)
 *  - macOS:   `hdiutil attach -readonly` / `hdiutil detach`
 *
 * Returns `{ isoPath, mountPoint, device, isRamDisk, unmount() }`.
 */
export async function autoMountIsoStream(byteStream, { label = 'mirage', platform = process.platform } = {}) {
  const { dir, isRamDisk } = await chooseTempIsoDir(platform);
  const safeLabel = String(label).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32) || 'mirage';
  const rand = crypto.randomBytes(6).toString('hex');
  const isoPath = path.join(dir, `mirage-${safeLabel}-${rand}.iso`);

  const fh = await fsp.open(isoPath, 'w', 0o600);
  let totalBytes = 0;
  try {
    for await (const chunk of byteStream) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      await fh.write(buf, 0, buf.length, totalBytes);
      totalBytes += buf.length;
    }
  } catch (err) {
    await fh.close().catch(() => {});
    await secureDeleteFile(isoPath);
    throw err;
  }
  await fh.close();

  try {
    if (platform === 'win32') {
      const escaped = isoPath.replace(/'/g, "''");
      const { stdout } = await execFileAsync('powershell.exe', [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        `$img = Mount-DiskImage -ImagePath '${escaped}' -PassThru; $vol = ($img | Get-Volume); if ($vol -and $vol.DriveLetter) { Write-Output ($vol.DriveLetter + ':\\') }`,
      ]);
      const mountPoint = stdout.trim() || '(Mounted in File Explorer)';
      return {
        isoPath,
        totalBytes,
        mountPoint,
        device: isoPath,
        isRamDisk,
        async unmount() {
          await execFileAsync('powershell.exe', [
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            `Dismount-DiskImage -ImagePath '${escaped}' | Out-Null`,
          ]).catch(() => {});
          await secureDeleteFile(isoPath);
        },
      };
    }

    if (platform === 'darwin') {
      const { stdout } = await execFileAsync('hdiutil', ['attach', '-readonly', isoPath]);
      const lines = stdout.trim().split(/\r?\n/);
      let device = null;
      let mountPoint = null;
      for (const line of lines) {
        const cols = line.split(/\t+/).map((s) => s.trim()).filter(Boolean);
        if (cols[0]?.startsWith('/dev/disk') && !device) device = cols[0];
        const volCol = cols.find((c) => c.startsWith('/Volumes/'));
        if (volCol) mountPoint = volCol;
      }
      return {
        isoPath,
        totalBytes,
        mountPoint: mountPoint || '(Mounted in /Volumes)',
        device: device || isoPath,
        isRamDisk,
        async unmount() {
          if (device) {
            await execFileAsync('hdiutil', ['detach', device]).catch(() =>
              execFileAsync('hdiutil', ['detach', '-force', device]).catch(() => {}),
            );
          }
          await secureDeleteFile(isoPath);
        },
      };
    }

    if (platform === 'linux') {
      const { stdout: loopOut } = await execFileAsync('udisksctl', [
        'loop-setup',
        '-f',
        isoPath,
        '-r',
        '--no-user-interaction',
      ]);
      const loopMatch = loopOut.match(/(\/dev\/loop\d+)/);
      if (!loopMatch) {
        throw new Error(`Could not determine loop device from udisksctl output: ${loopOut}`);
      }
      const loopDev = loopMatch[1];
      let mountPoint = loopDev;
      try {
        const { stdout: mountOut } = await execFileAsync('udisksctl', [
          'mount',
          '-b',
          loopDev,
          '--no-user-interaction',
        ]);
        const m = mountOut.match(/at\s+(.+?)\.?\s*$/);
        if (m) mountPoint = m[1];
      } catch {
        // Desktop automounter (GNOME/KDE) may have already mounted loopDev immediately after loop-setup
      }
      return {
        isoPath,
        totalBytes,
        mountPoint,
        device: loopDev,
        isRamDisk,
        async unmount() {
          await execFileAsync('udisksctl', ['unmount', '-b', loopDev, '--no-user-interaction']).catch(() => {});
          await execFileAsync('udisksctl', ['loop-delete', '-b', loopDev, '--no-user-interaction']).catch(() => {});
          await secureDeleteFile(isoPath);
        },
      };
    }

    throw new Error(`Unsupported platform for auto-iso mount: ${platform}`);
  } catch (err) {
    await secureDeleteFile(isoPath);
    throw err;
  }
}
