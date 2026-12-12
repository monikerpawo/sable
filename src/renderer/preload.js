'use strict';

const { contextBridge, ipcRenderer } = require('electron');

// Narrow, explicit surface. No `ipcRenderer` passthrough: the renderer can
// only call the channels listed here.
contextBridge.exposeInMainWorld('api', {
  info: () => ipcRenderer.invoke('app:info'),

  engine: {
    start: () => ipcRenderer.invoke('engine:start'),
    stop: () => ipcRenderer.invoke('engine:stop'),
    status: () => ipcRenderer.invoke('engine:status')
  },

  phishlets: {
    list: () => ipcRenderer.invoke('phishlets:list'),
    read: (name) => ipcRenderer.invoke('phishlets:read', name),
    save: (name, text) => ipcRenderer.invoke('phishlets:save', { name, text }),
    create: (text) => ipcRenderer.invoke('phishlets:create', { text })
  },

  lures: {
    list: () => ipcRenderer.invoke('lures:list'),
    create: (spec) => ipcRenderer.invoke('lures:create', spec),
    revoke: (token) => ipcRenderer.invoke('lures:revoke', token)
  },

  gateways: {
    list: () => ipcRenderer.invoke('gateways:list'),
    update: (id, patch) => ipcRenderer.invoke('gateways:update', { id, patch }),
    adopt: (id) => ipcRenderer.invoke('gateways:adopt', id),
    preview: (id, html) => ipcRenderer.invoke('gateways:preview', { id, html })
  },

  burn: {
    status: () => ipcRenderer.invoke('burn:status'),
    start: (opts) => ipcRenderer.invoke('burn:start', opts),
    end: () => ipcRenderer.invoke('burn:end')
  },

  sessions: {
    list: (opts) => ipcRenderer.invoke('sessions:list', opts),
    detail: (id) => ipcRenderer.invoke('sessions:detail', id),
    export: (id, format) => ipcRenderer.invoke('sessions:export', { id, format }),
    saveExport: (id, format) => ipcRenderer.invoke('sessions:saveExport', { id, format }),
    openLive: (id) => ipcRenderer.invoke('sessions:openLive', id),
    liveLink: (id) => ipcRenderer.invoke('sessions:liveLink', id)
  },

  certs: {
    list: () => ipcRenderer.invoke('certs:list'),
    ca: () => ipcRenderer.invoke('certs:ca'),
    issue: (spec) => ipcRenderer.invoke('certs:issue', spec)
  },

  setup: {
    status: () => ipcRenderer.invoke('setup:status'),
    save: (patch) => ipcRenderer.invoke('setup:save', patch),
    dns: (domain) => ipcRenderer.invoke('setup:dns', domain),
    complete: (patch) => ipcRenderer.invoke('setup:complete', patch)
  },

  dc: {
    describe: () => ipcRenderer.invoke('dc:describe'),
    begin: (provider, options) => ipcRenderer.invoke('dc:begin', { provider, options }),
    cancel: (sessionId) => ipcRenderer.invoke('dc:cancel', sessionId),
    markCa: (sessionId, subtype, raw) => ipcRenderer.invoke('dc:markCa', { sessionId, subtype, raw }),
    detail: (sessionId) => ipcRenderer.invoke('dc:detail', sessionId),
    reissue: (sessionId) => ipcRenderer.invoke('dc:reissue', sessionId),
    lure: (sessionId, options) => ipcRenderer.invoke('dc:lure', { sessionId, options }),
    saveLure: (sessionId, options) => ipcRenderer.invoke('dc:saveLure', { sessionId, options }),
    config: (patch) => ipcRenderer.invoke('dc:config', patch),
    export: (sessionId, format) => ipcRenderer.invoke('dc:export', { sessionId, format }),
    openWebmail: (sessionId) => ipcRenderer.invoke('dc:openWebmail', sessionId),
    listMail: (sessionId, limit) => ipcRenderer.invoke('dc:listMail', { sessionId, limit }),
    readMail: (sessionId, id) => ipcRenderer.invoke('dc:readMail', { sessionId, id }),
    identities: () => ipcRenderer.invoke('dc:identities'),
    identity: (identityId) => ipcRenderer.invoke('dc:identity', identityId)
  },

  log: {
    tail: (limit) => ipcRenderer.invoke('log:tail', limit),
    recent: () => ipcRenderer.invoke('log:recent')
  },

  clipboard: (text) => ipcRenderer.invoke('clipboard:write', text),
  openExternal: (url) => ipcRenderer.invoke('shell:openExternal', url),

  on: (channel, handler) => {
    const allowed = new Set([
      'engine:log', 'engine:request', 'engine:capture', 'engine:sessions',
      'engine:phishlets', 'engine:status', 'engine:devicecode', 'engine:burn'
    ]);
    if (!allowed.has(channel)) throw new Error(`channel not allowed: ${channel}`);
    const wrapped = (_event, payload) => handler(payload);
    ipcRenderer.on(channel, wrapped);
    return () => ipcRenderer.removeListener(channel, wrapped);
  }
});
