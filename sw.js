"use strict";
/* Serves the encrypted UI under app/: decrypts app.bin in memory with the key the prompt stored in IndexedDB. */
const DB = "tgui";
const STORE = "keys";
const KEY = "current";
const TYPES = {
  html: "text/html; charset=utf-8",
  htm: "text/html; charset=utf-8",
  js: "text/javascript; charset=utf-8",
  mjs: "text/javascript; charset=utf-8",
  css: "text/css; charset=utf-8",
  json: "application/json; charset=utf-8",
  svg: "image/svg+xml",
  txt: "text/plain; charset=utf-8",
};
const ROOT = new URL("./", self.location.href);
const SCOPE = new URL(self.registration.scope);

let cache = null;
let loading = null;

function bytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function keyStore(mode, action) {
  const db = await openDb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const req = action(tx.objectStore(STORE));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

const getKey = () => keyStore("readonly", (s) => s.get(KEY));
const deleteKey = () => keyStore("readwrite", (s) => s.delete(KEY)).catch(() => {});

async function decrypt(record) {
  let site;
  try {
    const res = await fetch(new URL("site.json", ROOT), { cache: "no-store" });
    if (!res.ok) throw new Error("site.json");
    site = await res.json();
  } catch {
    if (cache && cache.keyId === record.keyId) return cache.files;
    throw new Error("offline");
  }
  if (cache && cache.keyId === record.keyId && cache.bundle === site.bundle) return cache.files;
  if (site.keyId !== record.keyId) return null;
  const bin = await (await fetch(new URL(site.bundle, ROOT))).arrayBuffer();
  let plain;
  try {
    plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(site.iv) }, record.key, bin);
  } catch {
    return null;
  }
  const text = await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
  const files = new Map();
  for (const [path, b64] of Object.entries(JSON.parse(text))) files.set(path, bytes(b64));
  cache = { keyId: record.keyId, bundle: site.bundle, files };
  return files;
}

async function loadFiles(checkSite) {
  const record = await getKey();
  if (!record || !record.key) {
    cache = null;
    return null;
  }
  if (!checkSite && cache && cache.keyId === record.keyId) return cache.files;
  if (!loading) loading = decrypt(record).finally(() => { loading = null; });
  const files = await loading;
  if (!files) {
    cache = null;
    await deleteKey();
  }
  return files;
}

function extension(path) {
  const name = path.slice(path.lastIndexOf("/") + 1);
  return name.includes(".") ? name.slice(name.lastIndexOf(".") + 1).toLowerCase() : "";
}

function locked(request, url) {
  if (request.mode === "navigate") {
    const next = url.pathname.slice(SCOPE.pathname.length) + url.search;
    return Response.redirect(new URL(`index.html?next=${encodeURIComponent(next)}`, ROOT).href, 302);
  }
  return new Response("locked", { status: 401, headers: { "content-type": "text/plain" } });
}

async function handle(request, url) {
  let rel;
  try {
    rel = decodeURIComponent(url.pathname.slice(SCOPE.pathname.length));
  } catch {
    return fetch(request);
  }
  if (rel === "" || rel.endsWith("/")) rel += "index.html";
  const ext = extension(rel);
  let files = null;
  try {
    files = await loadFiles(request.mode === "navigate");
  } catch {
    files = null;
  }
  if (!files) {
    if (ext && !TYPES[ext]) return fetch(request);
    return locked(request, url);
  }
  if (files.has(rel)) {
    return new Response(files.get(rel), {
      headers: { "content-type": TYPES[ext] || "application/octet-stream", "cache-control": "no-store" },
    });
  }
  if (!ext && files.has(`${rel}/index.html`)) return Response.redirect(new URL(`${url.pathname}/${url.search}`, url).href, 302);
  return fetch(request);
}

self.addEventListener("install", (event) => event.waitUntil(self.skipWaiting()));
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));
self.addEventListener("message", (event) => {
  if (event.data === "lock") {
    cache = null;
    event.waitUntil(deleteKey());
  }
});
self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== self.location.origin || !url.pathname.startsWith(SCOPE.pathname)) return;
  event.respondWith(handle(event.request, url));
});
