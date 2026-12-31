import net from 'node:net';

// NBD Fixed Newstyle Protocol Constants (https://github.com/NetworkBlockDevice/nbd/blob/master/doc/proto.md)
const NBDMAGIC = 0x4e42444d41474943n;
const IHAVEOPT = 0x49484156454f5054n;
const NBD_REP_MAGIC = 0x0003e889045565a9n;

const NBD_FLAG_FIXED_NEWSTYLE = 1 << 0;
const NBD_FLAG_NO_ZEROES = 1 << 1;

const NBD_FLAG_HAS_FLAGS = 1 << 0;
const NBD_FLAG_READ_ONLY = 1 << 1;

const NBD_OPT_EXPORT_NAME = 1;
const NBD_OPT_ABORT = 2;
const NBD_OPT_LIST = 3;
const NBD_OPT_INFO = 6;
const NBD_OPT_GO = 7;

const NBD_REP_ACK = 1;
const NBD_REP_SERVER = 2;
const NBD_REP_INFO = 3;
const NBD_REP_ERR_UNSUP = (1 << 31) | 1;

const NBD_INFO_EXPORT = 0;
const NBD_INFO_BLOCK_SIZE = 3;

const NBD_REQUEST_MAGIC = 0x25609513;
const NBD_SIMPLE_REPLY_MAGIC = 0x67446698;

const NBD_CMD_READ = 0;
const NBD_CMD_WRITE = 1;
const NBD_CMD_DISC = 2;
const NBD_CMD_FLUSH = 3;

const NBD_EIO = 5;
const NBD_EINVAL = 22;
const NBD_EROFS = 30;

function writeOptionReply(socket, option, replyType, payload = Buffer.alloc(0)) {
  const hdr = Buffer.alloc(20);
  hdr.writeBigUInt64BE(NBD_REP_MAGIC, 0);
  hdr.writeUInt32BE(option >>> 0, 8);
  hdr.writeUInt32BE(replyType >>> 0, 12);
  hdr.writeUInt32BE(payload.length >>> 0, 16);
  socket.write(payload.length > 0 ? Buffer.concat([hdr, payload]) : hdr);
}

/**
 * Start a localhost-only read-only Linux NBD (Network Block Device) server serving
 * the decrypted ISO image sectors directly from the encrypted shards on demand.
 *
 * Mount on Linux with zero plaintext on disk:
 *   sudo modprobe nbd
 *   sudo nbd-client 127.0.0.1 <port> /dev/nbd0 -N mirage -r
 *   sudo mount -o ro /dev/nbd0 /mnt/mirage
 */
export function attachNbdConnection(socket, isoByteSource, { exportName = 'mirage' } = {}) {
  const totalSize = BigInt(isoByteSource.totalSize);
  const transmissionFlags = NBD_FLAG_HAS_FLAGS | NBD_FLAG_READ_ONLY;
  socket.on('error', () => socket.destroy());

  let buf = Buffer.alloc(0);
  let state = 'client_flags';
  let clientFlags = 0;
  let processing = false;

  // Send Fixed Newstyle server greeting
  const greeting = Buffer.alloc(18);
  greeting.writeBigUInt64BE(NBDMAGIC, 0);
  greeting.writeBigUInt64BE(IHAVEOPT, 8);
  greeting.writeUInt16BE(NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES, 16);
  socket.write(greeting);

  async function processBuffer() {
    if (processing) return;
    processing = true;
    try {
      while (!socket.destroyed) {
        if (state === 'client_flags') {
          if (buf.length < 4) break;
          clientFlags = buf.readUInt32BE(0);
          buf = buf.subarray(4);
          state = 'options';
          continue;
        }

        if (state === 'options') {
          if (buf.length < 16) break;
          const magic = buf.readBigUInt64BE(0);
          if (magic !== IHAVEOPT) {
            socket.destroy();
            break;
          }
          const opt = buf.readUInt32BE(8);
          const dataLen = buf.readUInt32BE(12);
          if (buf.length < 16 + dataLen) break;
          buf = buf.subarray(16 + dataLen);

          if (opt === NBD_OPT_ABORT) {
            writeOptionReply(socket, opt, NBD_REP_ACK);
            socket.end();
            break;
          } else if (opt === NBD_OPT_LIST) {
            const nameBuf = Buffer.from(exportName, 'utf8');
            const payload = Buffer.alloc(4 + nameBuf.length);
            payload.writeUInt32BE(nameBuf.length, 0);
            nameBuf.copy(payload, 4);
            writeOptionReply(socket, opt, NBD_REP_SERVER, payload);
            writeOptionReply(socket, opt, NBD_REP_ACK);
          } else if (opt === NBD_OPT_EXPORT_NAME) {
            const noZeroes = (clientFlags & NBD_FLAG_NO_ZEROES) !== 0;
            const reply = Buffer.alloc(noZeroes ? 10 : 134, 0);
            reply.writeBigUInt64BE(totalSize, 0);
            reply.writeUInt16BE(transmissionFlags, 8);
            socket.write(reply);
            state = 'transmission';
          } else if (opt === NBD_OPT_INFO || opt === NBD_OPT_GO) {
            const expInfo = Buffer.alloc(12);
            expInfo.writeUInt16BE(NBD_INFO_EXPORT, 0);
            expInfo.writeBigUInt64BE(totalSize, 2);
            expInfo.writeUInt16BE(transmissionFlags, 10);
            writeOptionReply(socket, opt, NBD_REP_INFO, expInfo);

            const blkInfo = Buffer.alloc(14);
            blkInfo.writeUInt16BE(NBD_INFO_BLOCK_SIZE, 0);
            blkInfo.writeUInt32BE(512, 2); // min block size
            blkInfo.writeUInt32BE(4096, 6); // preferred block size
            blkInfo.writeUInt32BE(32 * 1024 * 1024, 10); // max block size
            writeOptionReply(socket, opt, NBD_REP_INFO, blkInfo);

            writeOptionReply(socket, opt, NBD_REP_ACK);
            if (opt === NBD_OPT_GO) {
              state = 'transmission';
            }
          } else {
            writeOptionReply(socket, opt, NBD_REP_ERR_UNSUP);
          }
          continue;
        }

        if (state === 'transmission') {
          if (buf.length < 28) break;
          const magic = buf.readUInt32BE(0);
          if (magic !== NBD_REQUEST_MAGIC) {
            socket.destroy();
            break;
          }
          const cmdType = buf.readUInt16BE(6);
          const handle = Buffer.from(buf.subarray(8, 16));
          const offset = buf.readBigUInt64BE(16);
          const length = buf.readUInt32BE(24);

          if (cmdType === NBD_CMD_WRITE) {
            if (buf.length < 28 + length) break;
            buf = buf.subarray(28 + length);
            const reply = Buffer.alloc(16);
            reply.writeUInt32BE(NBD_SIMPLE_REPLY_MAGIC, 0);
            reply.writeUInt32BE(NBD_EROFS, 4);
            handle.copy(reply, 8);
            socket.write(reply);
            continue;
          }

          buf = buf.subarray(28);

          if (cmdType === NBD_CMD_DISC) {
            socket.end();
            break;
          }

          if (cmdType === NBD_CMD_FLUSH) {
            const reply = Buffer.alloc(16);
            reply.writeUInt32BE(NBD_SIMPLE_REPLY_MAGIC, 0);
            reply.writeUInt32BE(0, 4);
            handle.copy(reply, 8);
            socket.write(reply);
            continue;
          }

          if (cmdType === NBD_CMD_READ) {
            const offNum = Number(offset);
            if (offset + BigInt(length) > totalSize) {
              const reply = Buffer.alloc(16);
              reply.writeUInt32BE(NBD_SIMPLE_REPLY_MAGIC, 0);
              reply.writeUInt32BE(NBD_EINVAL, 4);
              handle.copy(reply, 8);
              socket.write(reply);
              continue;
            }
            try {
              const data = await isoByteSource.readRange(offNum, length);
              const reply = Buffer.alloc(16);
              reply.writeUInt32BE(NBD_SIMPLE_REPLY_MAGIC, 0);
              reply.writeUInt32BE(0, 4);
              handle.copy(reply, 8);
              socket.write(Buffer.concat([reply, data]));
            } catch {
              const reply = Buffer.alloc(16);
              reply.writeUInt32BE(NBD_SIMPLE_REPLY_MAGIC, 0);
              reply.writeUInt32BE(NBD_EIO, 4);
              handle.copy(reply, 8);
              socket.write(reply);
            }
            continue;
          }

          // Unsupported command
          const reply = Buffer.alloc(16);
          reply.writeUInt32BE(NBD_SIMPLE_REPLY_MAGIC, 0);
          reply.writeUInt32BE(NBD_EINVAL, 4);
          handle.copy(reply, 8);
          socket.write(reply);
        }
      }
    } finally {
      processing = false;
    }
  }

  socket.on('data', (chunk) => {
    buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
    processBuffer();
  });
}

export async function startNbdServer(isoByteSource, { host = '127.0.0.1', port = 10809, exportName = 'mirage' } = {}) {
  const activeSockets = new Set();

  const server = net.createServer((socket) => {
    activeSockets.add(socket);
    socket.on('close', () => activeSockets.delete(socket));
    attachNbdConnection(socket, isoByteSource, { exportName });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;

  return {
    server,
    host,
    port: actualPort,
    exportName,
    close: async () => {
      for (const s of activeSockets) s.destroy();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}
