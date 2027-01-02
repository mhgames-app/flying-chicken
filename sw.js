// 잠긴 웹(lock-site.mjs)을 연다. 비밀번호 화면이 저장한 열쇠로 _locked/의 파일을 풀어 원래 주소로 돌려준다.
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', json: 'application/json; charset=utf-8' };
const PASS = /^(stages\/|_locked\/|version\.json$|sw\.js$|deploy-sha\.txt$)/;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));

const request = (req) => new Promise((resolve, reject) => {
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(req.error);
});

async function keyStore(mode) {
  const open = indexedDB.open('web-lock', 1);
  open.onupgradeneeded = () => open.result.createObjectStore('keys');
  return (await request(open)).transaction('keys', mode).objectStore('keys');
}

async function open(path, original) {
  const saved = await request((await keyStore('readonly')).get('site'));
  if (!saved || (saved.until && saved.until < Date.now())) return fetch(original);
  const res = await fetch(new URL('_locked/' + path, self.registration.scope), { cache: 'no-cache' });
  if (!res.ok) return fetch(original);
  const bytes = new Uint8Array(await res.arrayBuffer());
  let body;
  try {
    const key = await crypto.subtle.importKey('raw', saved.raw, 'AES-GCM', false, ['decrypt']);
    body = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12) }, key, bytes.slice(12));
  } catch {
    // 비밀번호가 바뀌었다
    await request((await keyStore('readwrite')).delete('site'));
    return fetch(original);
  }
  const plain = new Response(body).body.pipeThrough(new DecompressionStream('gzip'));
  return new Response(plain, { headers: { 'Content-Type': TYPES[path.split('.').pop()] ?? 'application/octet-stream' } });
}

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  const scope = new URL(self.registration.scope);
  if (event.request.method !== 'GET' || url.origin !== scope.origin || !url.pathname.startsWith(scope.pathname)) return;
  let path = url.pathname.slice(scope.pathname.length);
  if (path === '' || path.endsWith('/')) path += 'index.html';
  if (PASS.test(path)) return;
  event.respondWith(open(path, event.request));
});
