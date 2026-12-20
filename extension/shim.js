'use strict';

// MAIN-world shim for an origin replay of the new Outlook.
//
// The real app gets its AAD token from MSAL, but on a cold boot its
// `getAuthToken` hook is missing, so the first `POST /owa/startupdata.ashx`
// goes out unauthenticated, 401s, and parks the app on "Something went wrong".
// The token appears in the MSAL cache a moment later, so hook the app's own
// same-origin `/owa/` `/ows/` calls and attach it - waiting (bounded) when MSAL
// has not minted it yet. This mirrors the phishlet's inject_js shim; only the
// auth part is needed here (no capture beacons, no KMSI clicks).
(function () {
  if (window.__sableOriginShim) return;
  window.__sableOriginShim = true;

  function token() {
    try {
      var stores = [];
      try { stores.push(localStorage); } catch (e) { /* */ }
      try { stores.push(sessionStorage); } catch (e) { /* */ }
      for (var s = 0; s < stores.length; s++) {
        var ks = Object.keys(stores[s]);
        for (var i = 0; i < ks.length; i++) {
          if (!/accesstoken/i.test(ks[i])) continue;
          var v = JSON.parse(stores[s].getItem(ks[i]));
          if (v && (v.secret || v.accessToken)) return v.secret || v.accessToken;
        }
      }
    } catch (e) { /* fall through */ }
    return '';
  }

  function waitToken(cb) {
    var t = token();
    if (t) return cb(t);
    var n = 0;
    var iv = setInterval(function () {
      var t2 = token();
      if (t2 || ++n > 150) { clearInterval(iv); cb(t2 || ''); }
    }, 100);
  }

  function isOwa(u) {
    try {
      var x = new URL(typeof u === 'string' ? u : (u && u.url) || '', location.href);
      return x.origin === location.origin &&
        (x.pathname.indexOf('/owa/') === 0 || x.pathname.indexOf('/ows/') === 0);
    } catch (e) { return false; }
  }

  function withAuth(headers, t) {
    var h = new Headers(headers || {});
    if (!h.has('Authorization')) h.set('Authorization', 'Bearer ' + t);
    return h;
  }

  var _fetch = window.fetch;
  if (_fetch) {
    window.fetch = function (input, init, retried) {
      var self = this;
      try {
        if (isOwa(input)) {
          var t = token();
          if (t) {
            init = init || {};
            init.headers = withAuth(init.headers || (input && input.headers), t);
            return _fetch.call(self, input, init).then(function (res) {
              if (res.status === 401 && !retried) {
                return new Promise(function (resolve) {
                  waitToken(function (t2) { resolve(t2 ? window.fetch(input, init, true) : res); });
                });
              }
              return res;
            });
          }
          return new Promise(function (resolve) {
            waitToken(function (t2) {
              try { if (t2) { init = init || {}; init.headers = withAuth(init.headers || (input && input.headers), t2); } } catch (e) { /* */ }
              resolve(_fetch.call(self, input, init));
            });
          });
        }
      } catch (e) { /* fall through */ }
      return _fetch.call(self, input, init);
    };
  }

  var _setHeader = XMLHttpRequest.prototype.setRequestHeader;
  XMLHttpRequest.prototype.setRequestHeader = function (k, v) {
    try { if (String(k).toLowerCase() === 'authorization') this.__sableAuth = true; } catch (e) { /* */ }
    return _setHeader.apply(this, arguments);
  };
  var _open = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (m, u) {
    try { this.__sableOwa = isOwa(u); } catch (e) { /* */ }
    return _open.apply(this, arguments);
  };
  var _send = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function () {
    var self = this;
    var args = arguments;
    try {
      if (this.__sableOwa && !this.__sableAuth) {
        var t = token();
        if (t) { _setHeader.call(this, 'Authorization', 'Bearer ' + t); return _send.apply(this, args); }
        waitToken(function (t2) {
          try { if (t2) _setHeader.call(self, 'Authorization', 'Bearer ' + t2); } catch (e) { /* */ }
          try { _send.apply(self, args); } catch (e) { /* */ }
        });
        return;
      }
    } catch (e) { /* fall through */ }
    return _send.apply(this, args);
  };
})();
