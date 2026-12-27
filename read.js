'use strict';

// Shared by the page's Blob fallback and the streaming worker.
const giftRoot = new URL('.', typeof document === 'undefined'
  ? self.registration.scope : document.baseURI);
const giftCacheName = 'gift-cipher-v1:' + giftRoot.pathname;
const giftChunks = new Map();
const giftPending = new Map();
const giftMemoryLimit = 2 * 1024 * 1024;
let giftMemory = 0;
let giftDisk;

async function fetchGiftBytes(file, expected) {
  const url = new URL(file, giftRoot);
  if (url.origin !== giftRoot.origin || !url.href.startsWith(giftRoot.href)) {
    throw new Error('Unexpected resource');
  }
  for (let n = 0; ; n++) {
    const cancel = new AbortController();
    const timer = setTimeout(() => cancel.abort(), 12000);
    try {
      const response = await fetch(url, {
        signal: cancel.signal, mode: 'same-origin', redirect: 'error',
        credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store',
      });
      if (!response.ok) throw new Error('Unavailable: ' + response.status);
      const bytes = new Uint8Array(await response.arrayBuffer());
      if (expected !== undefined && bytes.byteLength !== expected) throw new Error('Incomplete packet');
      return bytes;
    } catch (error) {
      if (n >= 2) throw error;
    } finally {
      clearTimeout(timer);
    }
    await new Promise(resolve => setTimeout(resolve, 350 * (n + 1)));
  }
}

async function openPacket(key, bytes, label) {
  const clear = await crypto.subtle.decrypt({
    name: 'AES-GCM', iv: bytes.subarray(0, 12),
    additionalData: new TextEncoder().encode(label),
  }, key, bytes.subarray(12));
  return new Uint8Array(clear);
}

// Private browsing, storage pressure and slow cache backends must not block playback.
async function withGiftDisk(action) {
  if (giftDisk === null) return;
  let timer;
  try {
    giftDisk ??= self.caches.open(giftCacheName);
    return await Promise.race([
      giftDisk.then(action),
      new Promise((_, reject) => { timer = setTimeout(reject, 900); }),
    ]);
  } catch {
    giftDisk = null;
  } finally {
    clearTimeout(timer);
  }
}

function forgetPacket(url) {
  const packet = giftChunks.get(url);
  if (packet) {
    giftMemory -= packet.bytes.byteLength;
    giftChunks.delete(url);
  }
}

function getPacket(url, expected, bypassDisk = false) {
  const hit = giftChunks.get(url);
  if (hit && hit.bytes.byteLength === expected) {
    giftChunks.delete(url);
    giftChunks.set(url, hit);
    return Promise.resolve(hit);
  }
  if (giftPending.has(url)) return giftPending.get(url);
  const request = (async () => {
    let bytes;
    if (!bypassDisk) bytes = await withGiftDisk(async cache => {
      const response = await cache.match(url);
      if (!response) return;
      const buffer = await response.arrayBuffer();
      if (buffer.byteLength === expected) return new Uint8Array(buffer);
    });
    const saved = !!bytes;
    if (!bytes) bytes = await fetchGiftBytes(url, expected);
    const packet = { bytes, saved };
    if (bytes.byteLength <= giftMemoryLimit) {
      forgetPacket(url);
      while (giftMemory + bytes.byteLength > giftMemoryLimit) {
        forgetPacket(giftChunks.keys().next().value);
      }
      giftMemory += bytes.byteLength;
      giftChunks.set(url, packet);
    }
    return packet;
  })().finally(() => giftPending.delete(url));
  giftPending.set(url, request);
  return request;
}

function partInfo(file, index) {
  const name = file.id + '-' + index;
  const url = new URL('data/' + name + '.bin', giftRoot).href;
  // The existing packet format adds 12 bytes of IV and 16 bytes of GCM tag.
  const expected = Math.min(file.chunk, file.size - index * file.chunk) + 28;
  return { name, url, expected };
}

function prefetchPart(file, index) {
  if (giftPending.size >= 3 || self.navigator?.connection?.saveData) return;
  const { url, expected } = partInfo(file, index);
  getPacket(url, expected).catch(() => {}); // A later foreground request can retry.
}

async function readPart(key, file, index) {
  const { name, url, expected } = partInfo(file, index);
  let packet = await getPacket(url, expected);
  let clear;
  try {
    clear = await openPacket(key, packet.bytes, name);
  } catch (error) {
    // An old disk entry may have the same size and URL after a redeploy.
    if (!packet.saved || error.name !== 'OperationError') throw error;
    if (giftChunks.get(url) === packet) forgetPacket(url);
    packet = await getPacket(url, expected, true);
    clear = await openPacket(key, packet.bytes, name);
  }
  if (!packet.saved) {
    packet.saved = true;
    // Only authenticated ciphertext goes to disk. Never persist the key or plaintext.
    void withGiftDisk(cache => cache.put(url, new Response(packet.bytes)));
  }
  return clear;
}
