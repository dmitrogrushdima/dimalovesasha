'use strict';

const scope = self.registration.scope;
importScripts(new URL('read.js', scope).href);

self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));

const privateHeaders = {
  'Cache-Control': 'private, no-store',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'X-Content-Type-Options': 'nosniff',
};

function failure(status) {
  return new Response(null, { status, headers: privateHeaders });
}

// Each request has its own reply port. Never ask another tab for an absent key.
async function askClient(clientId, id) {
  const client = clientId && await self.clients.get(clientId);
  if (!client || !client.url.startsWith(scope)) return null;
  const { port1, port2 } = new MessageChannel();
  let timer;
  try {
    return await new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error('Client timed out')), 6000);
      port1.onmessage = event => resolve(event.data);
      port1.onmessageerror = reject;
      client.postMessage({ type: 'gift-key', id }, [port2]);
    });
  } finally {
    clearTimeout(timer);
    port1.close();
  }
}

// HTTP byte ranges are inclusive, including the two-byte probe used by Safari.
function byteRange(header, size) {
  if (header === null) return [0, size - 1];
  const match = /^bytes=(\d*)-(\d*)$/i.exec(header.trim());
  if (!match || !(match[1] || match[2])) return null;
  const start = match[1] ? Number(match[1]) : Math.max(0, size - Number(match[2]));
  const end = match[1] && match[2] ? Math.min(size - 1, Number(match[2])) : size - 1;
  return start <= end ? [start, end] : null;
}

function streamRange(key, file, start, end, signal) {
  let offset = start;
  return new ReadableStream({
    async pull(controller) {
      try {
        if (signal.aborted) throw signal.reason;
        const index = Math.floor(offset / file.chunk);
        const base = index * file.chunk;
        const current = readPart(key, file, index);
        // Video consumes more bytes per second. Cap lookahead and respect data saver.
        if (base + file.chunk <= end && /^(video|audio)\//.test(file.type)) {
          prefetchPart(file, index + 1);
          if (file.type.startsWith('video/') && base + 2 * file.chunk <= end) {
            prefetchPart(file, index + 2);
          }
        }
        const bytes = await current;
        if (!key) return; // Canceled while decrypting.
        if (signal.aborted) throw signal.reason;
        if (bytes.byteLength !== Math.min(file.chunk, file.size - base)) {
          throw new Error('Incomplete file part');
        }
        const next = Math.min(base + bytes.byteLength, end + 1);
        controller.enqueue(bytes.subarray(offset - base, next - base));
        offset = next;
        if (offset > end) {
          key = null;
          controller.close();
        }
      } catch (error) {
        key = null;
        controller.error(error);
      }
    },
    cancel() { key = null; },
  }, { highWaterMark: 0 });
}

async function respond(event, id) {
  let reply;
  try {
    reply = await askClient(event.clientId, id);
  } catch {
    return failure(504);
  }
  if (!reply?.key || reply.file?.id !== id) return failure(403);
  const { file, key } = reply;
  if (!Number.isSafeInteger(file.size) || file.size < 1 ||
      !Number.isSafeInteger(file.chunk) || file.chunk < 1 ||
      !/^(image|audio|video)\/[a-z0-9.+-]+$/i.test(file.type)) return failure(500);

  const { request } = event;
  const range = request.headers.get('Range');
  const bounds = byteRange(range, file.size);
  const headers = { ...privateHeaders, 'Accept-Ranges': 'bytes' };
  if (!bounds) {
    headers['Content-Range'] = 'bytes */' + file.size;
    return new Response(null, { status: 416, headers });
  }
  const [start, end] = bounds;
  headers['Content-Type'] = file.type;
  headers['Content-Length'] = String(end - start + 1);
  if (range) headers['Content-Range'] = 'bytes ' + start + '-' + end + '/' + file.size;
  const body = request.method === 'HEAD' ? null : streamRange(key, file, start, end, request.signal);
  return new Response(body, { status: range ? 206 : 200, headers });
}

self.addEventListener('fetch', event => {
  const { request } = event;
  if (request.method !== 'GET' && request.method !== 'HEAD') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || !url.href.startsWith(scope)) return;
  const relativePath = url.pathname.slice(new URL(scope).pathname.length);
  const match = /^protected\/([a-f0-9]{16})\.(?:mp4|mp3|m4a|png|jpg|webp)$/i.exec(relativePath);
  if (match) event.respondWith(respond(event, match[1]));
});
