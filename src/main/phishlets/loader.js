'use strict';

// Phishlet loader: YAML -> validated document -> compiled runtime phishlet,
// with hot reload.
//
// Validation is explicit rather than schema-library-driven: the phishlet
// surface is small, and an error message that names the exact field beats a
// JSON-Schema pointer. Every error carries `file`, `path`, and `message`.
//
// Hot reload watches the directory and debounces, because editors write files
// in several passes (truncate, write, rename) and a partial read would
// otherwise be reported as a validation failure.

const fs = require('fs');
const path = require('path');
const yaml = require('js-yaml');

const ALLOWED_WHERE = new Set(['body_form', 'body_json', 'header', 'cookie', 'url']);
const ALLOWED_TRANSFORMS = new Set(['trim', 'lower', 'urlencode', 'urldecode', 'base64', 'json']);
const ALLOWED_TOP = new Set([
  'name', 'target_domain', 'proxy_hosts', 'auth_urls', 'credential_keys',
  'capture', 'inject_js', 'base_domain', 'cloak', 'rewrite_policy', 'notes',
  'live_target', 'apex_owner', 'host_cookie_scope', 'personal', 'replay_hosts'
]);
const ALLOWED_HOST = new Set(['phish_sub', 'orig_sub', 'domain', 'landing', 'rewrite_policy']);
const ALLOWED_REPLAY_HOST = new Set(['match', 'host', 'domain']);
const ALLOWED_CAPTURE = new Set(['name', 'where', 'path', 'regex', 'regex_flags', 'session', 'transform', 'kind']);

class ValidationError extends Error {
  constructor(file, pathName, message) {
    super(`${file}: ${pathName}: ${message}`);
    this.name = 'ValidationError';
    this.file = file;
    this.pathName = pathName;
    this.detail = message;
  }
}

function checkKeys(file, obj, allowed, prefix) {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new ValidationError(file, prefix ? `${prefix}.${key}` : key, 'unknown field');
    }
  }
}

function asString(file, value, pathName, { allowEmpty = false } = {}) {
  if (typeof value !== 'string') {
    throw new ValidationError(file, pathName, `expected string, got ${Array.isArray(value) ? 'array' : typeof value}`);
  }
  if (!allowEmpty && !value.trim()) throw new ValidationError(file, pathName, 'must not be empty');
  return value;
}

function asArray(file, value, pathName, { allowEmpty = true } = {}) {
  if (!Array.isArray(value)) throw new ValidationError(file, pathName, 'expected a list');
  if (!allowEmpty && value.length === 0) throw new ValidationError(file, pathName, 'must not be empty');
  return value;
}

function validateDocument(doc, file) {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new ValidationError(file, '(root)', 'expected a mapping');
  }
  checkKeys(file, doc, ALLOWED_TOP, '');

  const name = asString(file, doc.name, 'name');
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(name)) {
    throw new ValidationError(file, 'name', 'must be lowercase alphanumeric with - or _');
  }

  const targetDomain = asString(file, doc.target_domain, 'target_domain');
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(targetDomain)) {
    throw new ValidationError(file, 'target_domain', 'must be a bare domain, e.g. "microsoft.com"');
  }

  if (doc.base_domain !== undefined) asString(file, doc.base_domain, 'base_domain');

  const hosts = asArray(file, doc.proxy_hosts, 'proxy_hosts', { allowEmpty: false });
  const seenPhish = new Set();
  hosts.forEach((host, i) => {
    const at = `proxy_hosts[${i}]`;
    if (!host || typeof host !== 'object') throw new ValidationError(file, at, 'expected a mapping');
    checkKeys(file, host, ALLOWED_HOST, at);
    asString(file, host.domain, `${at}.domain`);
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host.domain)) {
      throw new ValidationError(file, `${at}.domain`, 'must be a bare domain');
    }
    if (host.phish_sub !== undefined) asString(file, host.phish_sub, `${at}.phish_sub`, { allowEmpty: true });
    if (host.orig_sub !== undefined) asString(file, host.orig_sub, `${at}.orig_sub`, { allowEmpty: true });
    if (host.landing !== undefined) {
      const landing = asString(file, host.landing, `${at}.landing`);
      if (!landing.startsWith('/')) throw new ValidationError(file, `${at}.landing`, 'must start with "/"');
    }
    if (host.rewrite_policy !== undefined && (typeof host.rewrite_policy !== 'object' || Array.isArray(host.rewrite_policy))) {
      throw new ValidationError(file, `${at}.rewrite_policy`, 'expected a mapping');
    }
    const key = `${host.phish_sub || ''}|${host.domain}`;
    if (seenPhish.has(key)) throw new ValidationError(file, at, 'duplicate phish_sub/domain pair');
    seenPhish.add(key);
  });

  // replay_hosts: where a captured cookie belongs on the REAL site when its own
  // record lost the scope (every jar taken before origDomain, or any cookie the
  // app set from JS). It is replay-only metadata - the proxy never reads it.
  if (doc.replay_hosts !== undefined) {
    const list = asArray(file, doc.replay_hosts, 'replay_hosts');
    list.forEach((rule, i) => {
      const at = `replay_hosts[${i}]`;
      if (!rule || typeof rule !== 'object') throw new ValidationError(file, at, 'expected a mapping');
      checkKeys(file, rule, ALLOWED_REPLAY_HOST, at);
      const match = asString(file, rule.match, `${at}.match`);
      try { new RegExp(match); } catch (err) { throw new ValidationError(file, `${at}.match`, 'bad regex'); }
      if (rule.host === undefined && rule.domain === undefined) {
        throw new ValidationError(file, at, 'needs a host or a domain');
      }
      if (rule.host !== undefined) asString(file, rule.host, `${at}.host`);
      if (rule.domain !== undefined) asString(file, rule.domain, `${at}.domain`);
    });
  }

  // Two hosts must never claim the same phish subdomain: the proxy routes by
  // Host, so a duplicate would make one of them unreachable.
  const phishSubs = hosts.map((h) => h.phish_sub || '').filter(Boolean);
  if (new Set(phishSubs).size !== phishSubs.length) {
    throw new ValidationError(file, 'proxy_hosts', 'duplicate phish_sub values');
  }

  if (doc.auth_urls !== undefined) {
    asArray(file, doc.auth_urls, 'auth_urls').forEach((u, i) => asString(file, u, `auth_urls[${i}]`));
  }

  if (doc.credential_keys !== undefined) {
    if (typeof doc.credential_keys !== 'object' || Array.isArray(doc.credential_keys)) {
      throw new ValidationError(file, 'credential_keys', 'expected a mapping');
    }
    for (const [k, v] of Object.entries(doc.credential_keys)) {
      asString(file, v, `credential_keys.${k}`);
    }
  }

  if (doc.capture !== undefined) {
    asArray(file, doc.capture, 'capture').forEach((rule, i) => {
      const at = `capture[${i}]`;
      if (!rule || typeof rule !== 'object') throw new ValidationError(file, at, 'expected a mapping');
      checkKeys(file, rule, ALLOWED_CAPTURE, at);
      asString(file, rule.name, `${at}.name`);
      if (rule.where === undefined && rule.regex === undefined) {
        throw new ValidationError(file, at, 'needs either "where" or "regex"');
      }
      if (rule.where !== undefined) {
        asString(file, rule.where, `${at}.where`);
        if (!ALLOWED_WHERE.has(rule.where)) {
          throw new ValidationError(file, `${at}.where`, `must be one of ${[...ALLOWED_WHERE].join(', ')}`);
        }
        if (rule.where !== 'cookie' || true) {
          if (rule.path === undefined) throw new ValidationError(file, `${at}.path`, 'required for this extractor');
        }
        asString(file, rule.path, `${at}.path`);
      }
      if (rule.regex !== undefined) {
        asString(file, rule.regex, `${at}.regex`);
        try {
          new RegExp(rule.regex, rule.regex_flags || 'i');
        } catch (err) {
          throw new ValidationError(file, `${at}.regex`, `invalid regex: ${err.message}`);
        }
      }
      if (rule.session !== undefined) {
        // `session` is overloaded on purpose: `true` flags the value as a
        // session artefact (stored with kind `session`), while "request" /
        // "response" selects which side of the exchange the extractor reads.
        // Both meanings are cheap to support and the YAML reads naturally.
        const raw = rule.session;
        if (raw === true || raw === false) {
          // boolean flag, no further validation
        } else {
          asString(file, raw, `${at}.session`);
          if (!['request', 'response'].includes(raw)) {
            throw new ValidationError(file, `${at}.session`, 'must be true, false, "request" or "response"');
          }
        }
      }
      if (rule.transform !== undefined) {
        const list = Array.isArray(rule.transform) ? rule.transform : [rule.transform];
        for (const t of list) {
          const type = typeof t === 'string' ? t : t && t.type;
          if (!ALLOWED_TRANSFORMS.has(type)) {
            throw new ValidationError(file, `${at}.transform`, `unknown transform "${type}"`);
          }
        }
      }
      if (rule.kind !== undefined) {
        asString(file, rule.kind, `${at}.kind`);
        if (!['credential', 'token', 'cookie', 'meta', 'session', 'code'].includes(rule.kind)) {
          throw new ValidationError(file, `${at}.kind`, 'must be credential, token, cookie, meta, session or code');
        }
      }
    });
  }

  if (doc.inject_js !== undefined) asString(file, doc.inject_js, 'inject_js', { allowEmpty: true });

  if (doc.cloak !== undefined) {
    if (typeof doc.cloak !== 'object' || Array.isArray(doc.cloak)) {
      throw new ValidationError(file, 'cloak', 'expected a mapping');
    }
  }

  return doc;
}

function loadFile(file, options = {}) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    throw new ValidationError(file, '(file)', err.code === 'ENOENT' ? 'not found' : err.message);
  }
  let doc;
  try {
    doc = yaml.load(text, { schema: yaml.JSON_SCHEMA });
  } catch (err) {
    throw new ValidationError(file, '(yaml)', err.message.split('\n')[0]);
  }
  if (doc === null || doc === undefined) throw new ValidationError(file, '(root)', 'file is empty');
  if (options.baseDomain && doc.base_domain === undefined) doc.base_domain = options.baseDomain;
  validateDocument(doc, file);
  return doc;
}

class PhishletLoader {
  constructor(options = {}) {
    this.dir = options.dir;
    this.baseDomain = options.baseDomain || null;
    this.compile = options.compile;
    this.onChange = options.onChange || (() => {});
    this.onError = options.onError || (() => {});
    this.files = new Map();
    this.documents = new Map();
    this.compiled = new Map();
    this.errors = new Map();
    this.watcher = null;
    this.reloadTimer = null;
    this.debounceMs = options.debounceMs || 150;
  }

  // Read every *.yaml once and compile what validates. A bad file is recorded
  // but never takes the others down: partial success is the useful behaviour
  // when an operator is mid-edit on one target.
  loadAll() {
    if (!fs.existsSync(this.dir)) return this.report();
    const files = fs.readdirSync(this.dir).filter((f) => /\.ya?ml$/i.test(f)).sort();
    // Names whose source file still exists on disk, so the prune below only
    // drops phishlets that were genuinely deleted or renamed.
    const present = new Set(files.map((f) => path.join(this.dir, f)));
    const before = new Map(this.files);
    for (const f of files) this.loadOne(path.join(this.dir, f));
    for (const [name, file] of before) {
      if (!present.has(file) || this.files.get(name) !== file) {
        this.compiled.delete(name);
        this.documents.delete(name);
        this.files.delete(name);
      }
    }
    return this.report();
  }

  loadOne(file) {
    try {
      const doc = loadFile(file, { baseDomain: this.baseDomain });
      if (!this.compile) throw new Error('PhishletLoader: compile() is required');
      const compiled = this.compile(doc);
      this.files.set(doc.name, file);
      this.documents.set(doc.name, doc);
      this.compiled.set(doc.name, compiled);
      this.errors.delete(file);
      return compiled;
    } catch (err) {
      this.errors.set(file, {
        file,
        message: err.message,
        pathName: err.pathName || '',
        detail: err.detail || err.message
      });
      // If this file previously produced a phishlet, retire it: serving a
      // half-validated phishlet is worse than serving none.
      const prior = [...this.files.entries()].find(([, f]) => f === file);
      if (prior) {
        this.files.delete(prior[0]);
        this.documents.delete(prior[0]);
        this.compiled.delete(prior[0]);
      }
      this.onError(this.errors.get(file));
      return null;
    }
  }

  report() {
    return {
      loaded: [...this.compiled.values()],
      errors: [...this.errors.values()],
      files: [...this.files.entries()].map(([name, file]) => ({ name, file }))
    };
  }

  get(name) {
    return this.compiled.get(name) || null;
  }

  names() {
    return [...this.compiled.keys()];
  }

  // Watch for edits. Debounced because a single save can emit several events.
  watch() {
    if (this.watcher) return this;
    if (!fs.existsSync(this.dir)) fs.mkdirSync(this.dir, { recursive: true });
    const schedule = (filename) => {
      if (this.reloadTimer) clearTimeout(this.reloadTimer);
      this.reloadTimer = setTimeout(() => {
        this.reloadTimer = null;
        if (!filename || /\.ya?ml$/i.test(filename)) {
          const before = new Set(this.compiled.keys());
          this.loadAll();
          this.onChange({
            changed: filename ? path.basename(filename) : null,
            added: [...this.compiled.keys()].filter((n) => !before.has(n)),
            removed: [...before].filter((n) => !this.compiled.has(n)),
            loaded: this.names(),
            errors: [...this.errors.values()]
          });
        }
      }, this.debounceMs);
    };
    try {
      this.watcher = fs.watch(this.dir, { persistent: false }, (event, filename) => schedule(filename));
    } catch (err) {
      this.onError({ file: this.dir, message: `watch failed: ${err.message}`, detail: err.message });
    }
    return this;
  }

  unwatch() {
    if (this.reloadTimer) {
      clearTimeout(this.reloadTimer);
      this.reloadTimer = null;
    }
    if (this.watcher) {
      this.watcher.close();
      this.watcher = null;
    }
  }
}

module.exports = {
  PhishletLoader,
  loadFile,
  validateDocument,
  ValidationError,
  ALLOWED_WHERE,
  ALLOWED_TRANSFORMS,
  ALLOWED_CAPTURE
};
