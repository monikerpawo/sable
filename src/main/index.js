'use strict';

const path = require('path');
const fs = require('fs');
const { app, BrowserWindow, ipcMain, dialog, clipboard, shell } = require('electron');

const { Engine } = require('./engine');
const { seedPhishlets } = require('./phishlets/seeder');

const APP_ROOT = path.resolve(__dirname, '..', '..');

// Data lives next to the install during development and in the OS app-data
// directory once packaged, so an installed .exe never tries to write inside
// Program Files.
function resolvePaths() {
  const packaged = app.isPackaged;
  const userData = app.getPath('userData');
  return {
    root: APP_ROOT,
    dataDir: packaged ? path.join(userData, 'data') : path.join(APP_ROOT, 'data'),
    certDir: packaged ? path.join(userData, 'certs') : path.join(APP_ROOT, 'certs'),
    phishletDir: packaged ? path.join(userData, 'phishlets') : path.join(APP_ROOT, 'phishlets')
  };
}

// On an installed copy, seed the writable phishlet directory from the bundled
// copies, and refresh any that the operator has not edited (see seeder.js). A
// shipped host-map fix has to actually reach existing installs.
function seedBundledPhishlets(targetDir) {
  const bundled = path.join(APP_ROOT, 'phishlets');
  if (!fs.existsSync(bundled)) return null;
  try {
    const report = seedPhishlets(targetDir, bundled);
    for (const name of report.refreshed) {
      send('engine:log', { type: 'phishlets-refreshed', message: `updated bundled phishlet ${name}` });
    }
    for (const name of report.preserved) {
      send('engine:log', {
        type: 'phishlets-preserved',
        message: `${name} has local edits; a newer bundled copy exists and was not applied`
      });
    }
    return report;
  } catch (err) {
    send('engine:log', { type: 'warn', message: `phishlet seeding failed: ${err.message}` });
    return null;
  }
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    const win = BrowserWindow.getAllWindows()[0];
    if (win) {
      if (win.isMinimized()) win.restore();
      win.focus();
    }
  });
}

let mainWindow = null;
let engine = null;

function send(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1500,
    height: 960,
    minWidth: 1180,
    minHeight: 720,
    backgroundColor: '#0f1115',
    title: 'Sable',
    show: false,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
      preload: path.join(__dirname, '..', 'renderer', 'preload.js')
    }
  });

  mainWindow.removeMenu();
  mainWindow.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  mainWindow.once('ready-to-show', () => mainWindow.show());
  mainWindow.on('closed', () => {
    mainWindow = null;
  });
  return mainWindow;
}

function wireEngine() {
  engine.on('log', (entry) => send('engine:log', entry));
  engine.on('request', (entry) => send('engine:request', entry));
  engine.on('capture', (entry) => send('engine:capture', entry));
  engine.on('sessions', (list) => send('engine:sessions', list));
  engine.on('phishlets', (report) => send('engine:phishlets', report));
  engine.on('started', (status) => send('engine:status', status));
  engine.on('stopped', () => send('engine:status', { started: false }));
  engine.on('devicecode', (update) => send('engine:devicecode', update));
  engine.on('burn', (report) => send('engine:burn', report));
}

function registerIpc() {
  ipcMain.handle('app:info', () => ({
    version: app.getVersion(),
    platform: process.platform,
    electron: process.versions.electron,
    packaged: app.isPackaged,
    root: APP_ROOT
  }));

  ipcMain.handle('engine:start', async () => {
    if (!engine) {
      const paths = resolvePaths();
      if (app.isPackaged) seedBundledPhishlets(paths.phishletDir);
      engine = new Engine(paths);
      wireEngine();
    }
    return engine.start();
  });

  ipcMain.handle('engine:stop', async () => {
    if (engine) await engine.stop();
    return { started: false };
  });

  ipcMain.handle('engine:status', () => (engine ? engine.status() : { started: false }));

  ipcMain.handle('phishlets:list', () => (engine ? engine.listPhishlets() : { loaded: [], errors: [], files: [] }));
  ipcMain.handle('phishlets:read', (_e, name) => engine.readPhishlet(name));
  ipcMain.handle('phishlets:save', (_e, { name, text }) => engine.savePhishlet(name, text));
  ipcMain.handle('phishlets:create', (_e, { text }) => engine.createPhishlet(text));

  ipcMain.handle('lures:list', () => (engine ? engine.listLures() : []));
  ipcMain.handle('lures:create', (_e, spec) => engine.createLure(spec));
  ipcMain.handle('lures:revoke', (_e, token) => engine.revokeLure(token));
  ipcMain.handle('gateways:list', () => (engine ? engine.listGateways() : []));
  ipcMain.handle('gateways:update', (_e, { id, patch }) => engine.updateGateway(id, patch));
  ipcMain.handle('gateways:adopt', (_e, id) => engine.adoptGatewayFields(id));
  ipcMain.handle('gateways:preview', (_e, { id, html }) => engine.previewGateway(id, html));
  ipcMain.handle('burn:status', () => (engine ? engine.burnReport() : { active: false }));
  ipcMain.handle('burn:start', (_e, opts) => engine.burn(opts || {}));
  ipcMain.handle('burn:end', () => engine.endBurn());

  ipcMain.handle('sessions:list', (_e, { limit = 200, offset = 0 } = {}) =>
    (engine ? engine.listSessions(limit, offset) : []));
  ipcMain.handle('sessions:detail', (_e, id) => (engine ? engine.sessionDetail(id) : null));

  ipcMain.handle('sessions:export', (_e, { id, format }) => {
    const result = engine.exportSession(id, format);
    clipboard.writeText(result.content);
    return { ...result, copied: true };
  });

  ipcMain.handle('sessions:saveExport', async (_e, { id, format }) => {
    const result = engine.exportSession(id, format);
    const { canceled, filePath } = await dialog.showSaveDialog(mainWindow, {
      title: 'Save export',
      defaultPath: result.filename
    });
    if (canceled || !filePath) return { canceled: true };
    fs.writeFileSync(filePath, result.content, 'utf8');
    return { canceled: false, filePath };
  });

  ipcMain.handle('sessions:openLive', (_e, id) => engine.openLiveSession(id));
  ipcMain.handle('sessions:liveLink', (_e, id) => engine.mintLiveLink(id));

  ipcMain.handle('certs:list', () => (engine ? engine.certReport() : []));  ipcMain.handle('certs:ca', () => (engine ? engine.caPem() : null));
  ipcMain.handle('certs:issue', (_e, spec) => engine.issueCert(spec || {}));

  ipcMain.handle('setup:status', () => engine.setupStatus());
  ipcMain.handle('setup:save', (_e, patch) => engine.saveSetup(patch || {}));
  ipcMain.handle('setup:dns', (_e, domain) => engine.setupDnsCheck(domain));
  ipcMain.handle('setup:complete', (_e, patch) => engine.completeSetup(patch || {}));

  // --- device code (phase 10) ---------------------------------------------
  ipcMain.handle('dc:describe', () => (engine ? engine.dcDescribe() : null));
  ipcMain.handle('dc:begin', (_e, { provider, options }) => engine.dcBegin(provider, options));
  ipcMain.handle('dc:cancel', (_e, sessionId) => engine.dcCancel(sessionId));
  ipcMain.handle('dc:markCa', (_e, { sessionId, subtype, raw }) => engine.dcMarkCa(sessionId, subtype, raw));
  ipcMain.handle('dc:detail', (_e, sessionId) => engine.dcDetail(sessionId));
  ipcMain.handle('dc:reissue', (_e, sessionId) => engine.devicecode.reissue(sessionId));
  ipcMain.handle('dc:lure', (_e, { sessionId, options }) => engine.dcWriteLure(sessionId, options));
  ipcMain.handle('dc:saveLure', async (_e, { sessionId, options }) => {
    const result = engine.dcWriteLure(sessionId, options);
    const { canceled, filePath } = await dialog.showSaveDialog(mainWindow, {
      title: 'Save device-code lure',
      defaultPath: result.filename || 'lure.html'
    });
    if (canceled || !filePath) return { ...result, canceled: true };
    fs.writeFileSync(filePath, result.html, 'utf8');
    return { ...result, canceled: false, savedTo: filePath };
  });
  ipcMain.handle('dc:config', (_e, patch) => engine.dcSaveConfig(patch));
  ipcMain.handle('dc:export', (_e, { sessionId, format }) => {
    const result = engine.dcExport(sessionId, format);
    clipboard.writeText(result.content);
    return { ...result, copied: true };
  });
  ipcMain.handle('dc:openWebmail', (_e, sessionId) => engine.dcOpenWebmail(sessionId));
  ipcMain.handle('dc:listMail', (_e, { sessionId, limit }) => engine.dcListMail(sessionId, limit));
  ipcMain.handle('dc:readMail', (_e, { sessionId, id }) => engine.dcReadMail(sessionId, id));
  ipcMain.handle('dc:identities', () => (engine ? engine.dcIdentities() : []));
  ipcMain.handle('dc:identity', (_e, identityId) => engine.dcIdentity(identityId));

  ipcMain.handle('log:tail', (_e, limit = 200) => (engine ? engine.requestLog(limit) : []));
  ipcMain.handle('log:recent', () => (engine ? engine.recentRequests() : []));

  ipcMain.handle('clipboard:write', (_e, text) => {
    clipboard.writeText(String(text || ''));
    return true;
  });

  ipcMain.handle('shell:openExternal', async (_e, url) => {
    if (!/^https?:\/\//i.test(String(url))) return false;
    await shell.openExternal(url);
    return true;
  });
}

app.whenReady().then(async () => {
  registerIpc();
  const win = createWindow();
  // Boot the engine behind the window: the UI renders immediately and the
  // status event fills in ports once the listeners are live.
  if (!engine) {
    const paths = resolvePaths();
    if (app.isPackaged) seedBundledPhishlets(paths.phishletDir);
    engine = new Engine(paths);
    wireEngine();
  }
  win.webContents.once('did-finish-load', () => {
    engine.start().catch((err) => {
      send('engine:log', { type: 'error', message: `engine start failed: ${err.message}` });
    });
  });

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('before-quit', async (event) => {
  if (engine && engine.started) {
    event.preventDefault();
    const e = engine;
    engine = null;
    try {
      await e.stop();
    } catch (err) {
      // Shutdown is best-effort.
    }
    app.quit();
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
