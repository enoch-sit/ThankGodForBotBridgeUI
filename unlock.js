"use strict";
(() => {
  const DB = "tgui";
  const STORE = "keys";
  const KEY = "current";
  const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

  const form = document.getElementById("unlock");
  const input = document.getElementById("passkey");
  const button = document.getElementById("submit");
  const errorLine = document.getElementById("error");

  function normalize(value) {
    const raw = String(value || "").toUpperCase().replace(/[\s-]+/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
    if (raw.length !== 20 || [...raw].some((c) => !ALPHABET.includes(c))) throw new Error("The passkey is 20 letters and digits.");
    return raw.match(/.{4}/g).join("-");
  }

  function bytes(b64) {
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  }

  function openDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(STORE);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function putKey(record) {
    const db = await openDb();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, "readwrite");
      tx.objectStore(STORE).put(record, KEY);
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
    });
    db.close();
  }

  function nextUrl() {
    const appRoot = new URL("app/", location.href);
    const next = new URLSearchParams(location.search).get("next");
    if (next) {
      try {
        const target = new URL(next, appRoot);
        if (target.origin === location.origin && target.pathname.startsWith(appRoot.pathname)) return target.href;
      } catch {
        // fall through to the app home
      }
    }
    return new URL("index.html", appRoot).href;
  }

  function waitActive(reg) {
    return new Promise((resolve) => {
      const worker = reg.installing || reg.waiting;
      if (!worker) {
        resolve();
        return;
      }
      if (worker.state === "activated") {
        resolve();
        return;
      }
      worker.addEventListener("statechange", () => {
        if (worker.state === "activated" || worker.state === "redundant") resolve();
      });
    });
  }

  async function unlock() {
    const passkey = normalize(input.value);
    if (!("serviceWorker" in navigator) || !window.crypto || !crypto.subtle || typeof DecompressionStream === "undefined") {
      throw new Error("This browser cannot open the site.");
    }
    const siteRes = await fetch("site.json", { cache: "no-store" });
    if (!siteRes.ok) throw new Error("The site is not published yet.");
    const site = await siteRes.json();
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(passkey), "PBKDF2", false, ["deriveKey"]);
    const key = await crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: site.kdf.hash, iterations: site.kdf.iterations, salt: bytes(site.kdf.salt) },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"],
    );
    const bin = await (await fetch(site.bundle)).arrayBuffer();
    try {
      await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(site.iv) }, key, bin);
    } catch {
      throw new Error("Wrong passkey.");
    }
    await putKey({ key, keyId: site.keyId });
    const reg = await navigator.serviceWorker.register("sw.js", { scope: "./app/", updateViaCache: "none" });
    await waitActive(reg);
    location.replace(nextUrl());
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    errorLine.textContent = "";
    button.disabled = true;
    unlock()
      .catch((error) => {
        errorLine.textContent = error && error.message ? error.message : "Could not unlock.";
      })
      .finally(() => {
        button.disabled = false;
      });
  });
  input.focus();
})();
