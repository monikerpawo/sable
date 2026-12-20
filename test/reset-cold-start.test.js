'use strict';

// The replay cold start: `/.sable/reset?storage=1` must unregister the origin's
// service worker and drop its caches. A second replay of the same account while
// an older replay tab is still open is otherwise served that tab's OWA shell,
// `startupdata` goes out without a valid token and the app loops on 401 /
// "Something went wrong" instead of opening the mailbox.

const test = require('node:test');
const assert = require('node:assert');
const { ProxyServer } = require('../src/main/proxy/server');

function reset(server, url) {
  return new Promise((resolve) => {
    const headers = {};
    const res = {
      writeHead(code, h) { headers.code = code; Object.assign(headers, h || {}); },
      end() { resolve(headers); }
    };
    server.handleReset({}, res, {}, url);
  });
}

function resetBody(server, url) {
  return new Promise((resolve) => {
    const res = {
      writeHead() {},
      end(body) { resolve(String(body)); }
    };
    server.handleReset({}, res, {}, url);
  });
}

test('storage=1 clears worker/cache state', async () => {
  const s = new ProxyServer({});
  const h = await reset(s, '/.sable/reset?storage=1&to=%2Fmail%2F');
  assert.strictEqual(h.code, 200);
  assert.match(h['clear-site-data'], /"storage"/);
  assert.match(h['clear-site-data'], /"cache"/);
  assert.doesNotMatch(h['clear-site-data'], /"cookies"/, 'a replay keeps the planted jar');
});

test('cookies=1 still wipes cookies too', async () => {
  const s = new ProxyServer({});
  const h = await reset(s, '/.sable/reset?cookies=1&to=%2F');
  assert.match(h['clear-site-data'], /"cookies"/);
});

test('a plain reset sends no Clear-Site-Data', async () => {
  const s = new ProxyServer({});
  const h = await reset(s, '/.sable/reset?to=%2F');
  assert.strictEqual(h['clear-site-data'], undefined);
});

test('cold=1 hands the tab a worker-clear nonce on window.name', async () => {
  const s = new ProxyServer({});
  const h = await reset(s, '/.sable/reset?cold=1&to=%2Fmail%2F');
  assert.strictEqual(h.code, 200, 'the page still renders');
  assert.match(h['content-type'], /text\/html/);
  // The body is streamed, not in the headers; the nonce is in the inline script.
  const body = await resetBody(s, '/.sable/reset?cold=1&to=%2Fmail%2F');
  assert.match(body, /wn\.cold=/);
  assert.match(body, /sessionStorage/);
});
