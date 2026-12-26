/* Never cache personal transaction data or authenticated API responses. */
const CACHE='yasar-pearl-shell-v1';
const ASSETS=['/icon-180.png','/icon-512.png','/manifest.webmanifest'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(CACHE).then(c=>c.addAll(ASSETS)).then(()=>self.skipWaiting()));});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(names=>Promise.all(names.filter(x=>x!==CACHE).map(x=>caches.delete(x)))).then(()=>self.clients.claim()));});
self.addEventListener('fetch',e=>{
  const u=new URL(e.request.url);
  if(u.origin!==self.location.origin || u.pathname.startsWith('/api/') || e.request.mode==='navigate')return;
  if(!ASSETS.includes(u.pathname))return;
  e.respondWith(caches.match(e.request).then(x=>x||fetch(e.request)));
});
