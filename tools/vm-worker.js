// Dedicated module worker that owns the unkernel VM (driven by tools/microunkernel.js over postMessage).
//
// GitHub Pages and CDNs can answer a Range request with a plain 200 (cache miss), which unkernel's
// HTTP disk rejects. So the 4 MB Alpine image is fetched with a normal GET and served from memory.

const UNKERNEL_URL = 'https://cdn.jsdelivr.net/npm/unkernel@0.3.0-261202-b033dc7/dist/web.mjs';

let ukPromise = null;
let kernel = null;
let queue = Promise.resolve();
const bytesCache = new Map();

function postState(patch) {
  self.postMessage({ type: 'state', patch });
}

function memoryBlockDevice(bytes) {
  return {
    size: bytes.byteLength,
    readOnly: true,
    flags: 1, // F_RO
    blockSize: 512,
    read(off, views) {
      let pos = off;
      for (const v of views) {
        v.set(bytes.subarray(pos, pos + v.byteLength));
        pos += v.byteLength;
      }
    },
    write() {
      throw new Error('read-only disk');
    }
  };
}

function loadUnkernel() {
  if (!ukPromise) {
    ukPromise = import(/* @vite-ignore */ UNKERNEL_URL).catch((err) => {
      ukPromise = null;
      throw new Error(`Could not load unkernel from jsDelivr (${err && err.message ? err.message : err})`);
    });
  }
  return ukPromise;
}

const CACHE_NAME = 'pqctimeline-unkernel-v1';

async function fetchWithCache(url, fallbackUrl) {
  const urls = fallbackUrl && fallbackUrl !== url ? [url, fallbackUrl] : [url];
  let cache = null;
  try {
    if (typeof caches !== 'undefined') cache = await caches.open(CACHE_NAME);
  } catch {}
  if (cache) {
    for (const u of urls) {
      try {
        const hit = await cache.match(u);
        if (hit && hit.ok) return hit;
      } catch {}
    }
  }
  let lastErr = null;
  for (const u of urls) {
    try {
      const res = await fetch(u);
      if (!res.ok) throw new Error(`${u}: HTTP ${res.status}`);
      if (cache) cache.put(u, res.clone()).catch(() => {});
      return res;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`${url}: fetch failed`);
}

function loadBytes(url, gunzip, fallbackUrl) {
  const key = `${gunzip ? 'gz:' : ''}${url}`;
  if (!bytesCache.has(key)) {
    bytesCache.set(
      key,
      (async () => {
        const res = await fetchWithCache(url, fallbackUrl);
        if (gunzip) {
          if (typeof DecompressionStream !== 'function') throw new Error('This browser has no DecompressionStream');
          return new Uint8Array(await new Response(res.body.pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());
        }
        return new Uint8Array(await res.arrayBuffer());
      })().catch((err) => {
        bytesCache.delete(key);
        throw err;
      })
    );
  }
  return bytesCache.get(key);
}

async function doBoot({ wisp, distroUrl, distroFallbackUrl, opensslUrl, opensslFallbackUrl, scanSh }) {
  const t0 = performance.now();
  if (kernel) {
    try {
      await kernel.stop();
    } catch {}
    kernel = null;
  }
  postState({ status: 'booting', message: 'Loading unkernel…', error: '', wisp });
  const uk = await loadUnkernel();
  const support = await uk.checkSupport();
  if (!support.ok) {
    throw new Error(
      `This browser cannot run unkernel: ${(support.problems || []).join('; ') || 'WebAssembly JSPI is missing'}. Use Chrome or Edge 137+, Firefox 153+, or Safari 27+.`
    );
  }
  postState({ message: 'Downloading Alpine image (4 MB) and OpenSSL 3.5…' });
  const [alpine, opensslBin] = await Promise.all([
    loadBytes(distroUrl, false, distroFallbackUrl),
    loadBytes(opensslUrl, true, opensslFallbackUrl)
  ]);
  const toolsFs = new uk.MemoryFs();
  toolsFs.writeFile('/openssl', opensslBin, { mode: 0o755 });
  toolsFs.writeFile('/scan.sh', new TextEncoder().encode(scanSh), { mode: 0o755 });
  postState({ message: 'Booting Linux (Alpine 3.24)…' });
  const k = await uk.createKernel({
    worker: false,
    memoryMiB: 128,
    distro: memoryBlockDevice(alpine),
    net: uk.wispBackend(wisp),
    mounts: { '/opt/pqc': { fs: toolsFs, readOnly: true } },
    onProgress: (p) => postState({ message: `Booting Linux (${(p && p.stage) || 'loading'})…` })
  });
  const [ver, uname] = await Promise.all([k.exec('/opt/pqc/openssl', ['version']), k.exec('uname', ['-sr'])]);
  kernel = k;
  const info = {
    status: 'ready',
    message: '',
    bootMs: Math.round(performance.now() - t0),
    openssl: String(ver.stdout || '').trim(),
    kernel: String(uname.stdout || '').trim(),
    wisp
  };
  postState(info);
  return info;
}

async function handle(msg) {
  if (msg.type === 'boot') return doBoot(msg);
  if (msg.type === 'exec') {
    if (!kernel) throw new Error('VM is not running');
    const r = await kernel.exec(msg.file, msg.args || [], msg.opts || {});
    return { stdout: String(r.stdout || ''), stderr: String(r.stderr || ''), exitCode: r.exitCode };
  }
  if (msg.type === 'stop') {
    const k = kernel;
    kernel = null;
    if (k) {
      try {
        await k.stop();
      } catch {}
    }
    return {};
  }
  throw new Error(`unknown message type ${msg.type}`);
}

self.onmessage = (e) => {
  const msg = e.data || {};
  queue = queue
    .then(() => handle(msg))
    .then(
      (result) => self.postMessage({ type: 'result', id: msg.id, ok: true, result }),
      (err) => self.postMessage({ type: 'result', id: msg.id, ok: false, error: (err && err.message) || String(err) })
    );
};
