// Service Worker v3：自毁版。彻底停用 SW 并清空旧缓存，解决陈旧页面问题。
// 浏览器检测到字节变化即安装 → 删除全部缓存 → 注销自身 → 强制所有窗口重载。
self.addEventListener('install', (e) => {
  e.waitUntil(self.skipWaiting());
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.map((k) => caches.delete(k))))
      .then(() => self.registration.unregister())
      .then(() => self.clients.claim())
      .then(() => self.clients.matchAll({ type: 'window', includeUncontrolled: true }))
      .then((clients) => {
        for (const c of clients) {
          if ('navigate' in c) c.navigate(c.url).catch(() => {});
        }
      }),
  );
});
