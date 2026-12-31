import http from 'node:http';
import path from 'node:path';

const MIME_MAP = {
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.csv': 'text/csv; charset=utf-8',
  '.pdf': 'application/pdf',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.mkv': 'video/x-matroska',
  '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav',
  '.ogg': 'audio/ogg',
  '.flac': 'audio/flac',
  '.zip': 'application/zip',
  '.tar': 'application/x-tar',
  '.gz': 'application/gzip',
  '.iso': 'application/x-iso9660-image',
};

function guessMime(name) {
  const ext = path.extname(name).toLowerCase();
  return MIME_MAP[ext] || 'application/octet-stream';
}

function escapeXml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function encodeHref(relPath, isDir) {
  if (!relPath) return '/';
  const encoded = relPath
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
  return isDir ? `/${encoded}/` : `/${encoded}`;
}

function buildPropResponse(node, relPath) {
  const href = encodeHref(relPath, node.isDir);
  const displayName = node.name || '/';
  const mtime = new Date(node.mtimeMs || Date.now());
  const httpDate = mtime.toUTCString();
  const isoDate = mtime.toISOString();
  const etag = `"${node.lba}-${node.size}-${Math.floor((node.mtimeMs || 0) / 1000)}"`;

  const resourceType = node.isDir ? '<D:collection/>' : '';
  const contentProps = node.isDir
    ? ''
    : `<D:getcontentlength>${node.size}</D:getcontentlength><D:getcontenttype>${escapeXml(guessMime(node.name))}</D:getcontenttype>`;

  return (
    `<D:response>` +
    `<D:href>${escapeXml(href)}</D:href>` +
    `<D:propstat>` +
    `<D:prop>` +
    `<D:displayname>${escapeXml(displayName)}</D:displayname>` +
    `<D:resourcetype>${resourceType}</D:resourcetype>` +
    `<D:getlastmodified>${escapeXml(httpDate)}</D:getlastmodified>` +
    `<D:creationdate>${escapeXml(isoDate)}</D:creationdate>` +
    `<D:getetag>${escapeXml(etag)}</D:getetag>` +
    contentProps +
    `</D:prop>` +
    `<D:status>HTTP/1.1 200 OK</D:status>` +
    `</D:propstat>` +
    `</D:response>`
  );
}

function renderHtmlDir(dirPath, children) {
  const title = dirPath ? `/${dirPath}/` : '/';
  const rows = [];
  if (dirPath) {
    const parent = dirPath.split('/').slice(0, -1).join('/');
    rows.push(`<tr><td><a href="${encodeHref(parent, true)}">../</a></td><td>-</td></tr>`);
  }
  for (const child of children) {
    const href = encodeHref(child.path, child.isDir);
    const label = child.isDir ? `${child.name}/` : child.name;
    rows.push(
      `<tr><td><a href="${escapeXml(href)}">${escapeXml(label)}</a></td><td>${child.isDir ? '-' : child.size}</td></tr>`,
    );
  }
  return `<!doctype html><html><head><meta charset="utf-8"><title>Mirage Mount ${escapeXml(title)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:800px;margin:2rem auto;padding:0 1rem;background:#0f172a;color:#e2e8f0}
a{color:#38bdf8;text-decoration:none}a:hover{text-decoration:underline}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:0.4rem 0.6rem;border-bottom:1px solid #1e293b}</style>
</head><body><h2>Mirage Mounted Volume: ${escapeXml(title)}</h2>
<table><thead><tr><th>Name</th><th>Bytes</th></tr></thead><tbody>${rows.join('')}</tbody></table></body></html>`;
}

/**
 * Start a localhost-only read-only WebDAV server backed directly by an IsoReader
 * (which decrypts shards on demand in RAM with zero plaintext written to disk).
 *
 * Natively mountable without drivers on:
 *  - Windows: `net use Z: http://127.0.0.1:<port>/`
 *  - Linux:   `gio mount dav://127.0.0.1:<port>/` or `mount -t davfs`
 *  - macOS:   `mount_webdav http://127.0.0.1:<port>/ /Volumes/mirage`
 */
export function createWebDavHandler(isoReader) {
  return async (req, res) => {
    try {
      const method = (req.method || 'GET').toUpperCase();
      const rawUrl = (req.url || '/').split('?')[0];
      let decodedPath;
      try {
        decodedPath = decodeURIComponent(rawUrl);
      } catch {
        res.writeHead(400);
        res.end('Bad URL encoding');
        return;
      }

      if (method === 'OPTIONS') {
        res.writeHead(200, {
          Allow: 'OPTIONS, GET, HEAD, PROPFIND',
          DAV: '1, 2',
          'MS-Author-Via': 'DAV',
          'Accept-Ranges': 'bytes',
          'Content-Length': '0',
        });
        res.end();
        return;
      }

      if (['PUT', 'DELETE', 'MKCOL', 'MOVE', 'COPY', 'PROPPATCH', 'LOCK', 'UNLOCK'].includes(method)) {
        res.writeHead(403, { 'Content-Type': 'text/plain' });
        res.end('Read-only Mirage volume');
        return;
      }

      const node = await isoReader.resolvePath(decodedPath);
      if (!node) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }

      if (method === 'PROPFIND') {
        const depth = String(req.headers.depth ?? '1').toLowerCase();
        // Drain request body if any
        for await (const _ of req) {
          // ignore XML prop filter; return full standard prop set
        }
        const responses = [buildPropResponse(node, node.path)];
        if (node.isDir && depth !== '0') {
          const children = await isoReader.readDir(node);
          for (const child of children) {
            responses.push(buildPropResponse(child, child.path));
          }
        }
        const xml =
          `<?xml version="1.0" encoding="utf-8"?>` +
          `<D:multistatus xmlns:D="DAV:">${responses.join('')}</D:multistatus>`;
        const body = Buffer.from(xml, 'utf8');
        res.writeHead(207, {
          'Content-Type': 'application/xml; charset=utf-8',
          'Content-Length': String(body.length),
          DAV: '1, 2',
        });
        res.end(body);
        return;
      }

      if (method === 'GET' || method === 'HEAD') {
        if (node.isDir) {
          const children = await isoReader.readDir(node);
          const html = Buffer.from(renderHtmlDir(node.path, children), 'utf8');
          res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Length': String(html.length),
          });
          if (method === 'HEAD') res.end();
          else res.end(html);
          return;
        }

        const totalSize = node.size;
        const mime = guessMime(node.name);
        const mtime = new Date(node.mtimeMs || Date.now()).toUTCString();
        const etag = `"${node.lba}-${node.size}-${Math.floor((node.mtimeMs || 0) / 1000)}"`;
        const rangeHeader = req.headers.range;

        let start = 0;
        let end = totalSize > 0 ? totalSize - 1 : 0;
        let status = 200;

        if (rangeHeader && totalSize > 0) {
          const m = String(rangeHeader).match(/^bytes=(\d*)-(\d*)$/);
          if (!m) {
            res.writeHead(416, { 'Content-Range': `bytes */${totalSize}` });
            res.end();
            return;
          }
          if (m[1] === '' && m[2] !== '') {
            const suffix = Number(m[2]);
            start = Math.max(0, totalSize - suffix);
            end = totalSize - 1;
          } else {
            start = Number(m[1]);
            end = m[2] !== '' ? Math.min(totalSize - 1, Number(m[2])) : totalSize - 1;
          }
          if (Number.isNaN(start) || Number.isNaN(end) || start > end || start >= totalSize) {
            res.writeHead(416, { 'Content-Range': `bytes */${totalSize}` });
            res.end();
            return;
          }
          status = 206;
        }

        const contentLen = totalSize === 0 ? 0 : end - start + 1;
        const headers = {
          'Content-Type': mime,
          'Content-Length': String(contentLen),
          'Accept-Ranges': 'bytes',
          'Last-Modified': mtime,
          ETag: etag,
        };
        if (status === 206) {
          headers['Content-Range'] = `bytes ${start}-${end}/${totalSize}`;
        }

        res.writeHead(status, headers);
        if (method === 'HEAD' || contentLen === 0) {
          res.end();
          return;
        }

        const chunkSize = 128 * 1024;
        let pos = start;
        let rem = contentLen;
        while (rem > 0) {
          if (res.destroyed) break;
          const take = Math.min(chunkSize, rem);
          const data = await isoReader.readFileRange(node, pos, take);
          if (!res.write(data)) {
            await new Promise((r) => res.once('drain', r));
          }
          pos += data.length;
          rem -= data.length;
        }
        res.end();
        return;
      }

      res.writeHead(405, { Allow: 'OPTIONS, GET, HEAD, PROPFIND' });
      res.end('Method Not Allowed');
    } catch (err) {
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
      }
      res.end(`Internal Error: ${err.message}`);
    }
  };
}

export async function startWebDavServer(isoReader, { host = '127.0.0.1', port = 0 } = {}) {
  const server = http.createServer(createWebDavHandler(isoReader));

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
    url: `http://${host}:${actualPort}/`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}
