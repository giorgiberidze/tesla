// Mock electron module so bytecode loads, then hook getSignature
// Run with: ELECTRON_RUN_AS_NODE=1 "C:/Program Files/skadi/skadi.exe" trace_signature2.js

const fs = require('fs');
const path = require('path');
const Module = require('module');
const LOG = 'C:/Users/dell/Desktop/maps/signature_trace2.log';
fs.writeFileSync(LOG, '=== Trace v2 ===\n' + new Date().toISOString() + '\n');
function log(s) { const l = `[${new Date().toISOString()}] ${s}\n`; fs.appendFileSync(LOG,l); process.stderr.write(l); }

// Patch crypto before anything else
const crypto = require('crypto');
['createSign','createVerify','createHmac','createHash','sign','verify'].forEach(name => {
    const orig = crypto[name].bind(crypto);
    crypto[name] = function(...args) {
        const argStr = args.map(a => Buffer.isBuffer(a) ? `<Buf(${a.length}) ${a.slice(0,16).toString('hex')}>` :
            a && a.export ? `<KeyObject>` : JSON.stringify(String(a).slice(0,50))).join(', ');
        log(`crypto.${name}(${argStr})`);
        const r = orig(...args);
        if (r && typeof r === 'object') {
            ['update','sign','verify','digest','final'].forEach(m => {
                if (typeof r[m] === 'function') {
                    const om = r[m].bind(r);
                    r[m] = function(...a2) {
                        const s2 = a2.map(x => Buffer.isBuffer(x) ? `<Buf(${x.length}) ${x.slice(0,16).toString('hex')}>` :
                            JSON.stringify(String(x).slice(0,30))).join(', ');
                        log(`  .${m}(${s2})`);
                        const r2 = om(...a2);
                        if (Buffer.isBuffer(r2)) log(`  => <Buf(${r2.length}) ${r2.toString('hex')}>`);
                        return r2;
                    };
                }
            });
        }
        return r;
    };
});
log('Crypto patched');

// Create comprehensive Electron mock
const EventEmitter = require('events');
function mockApp() {
    const app = new EventEmitter();
    app.getPath = (name) => {
        const paths = { userData: 'C:/Users/dell/AppData/Roaming/skadi', appData: 'C:/Users/dell/AppData/Roaming', temp: 'C:/Users/dell/AppData/Local/Temp', home: 'C:/Users/dell' };
        return paths[name] || 'C:/tmp';
    };
    app.getVersion = () => '2026.4.4';
    app.getName = () => 'skadi';
    app.isReady = () => true;
    app.whenReady = () => Promise.resolve();
    app.quit = () => {};
    app.getAppPath = () => 'C:/Program Files/skadi/resources/app.asar';
    app.on('ready', cb => setTimeout(cb, 10));
    return app;
}
const ipcHandlers = {};
const mockElectron = {
    app: mockApp(),
    ipcMain: {
        on: (ch, fn) => { ipcHandlers[ch] = fn; log(`ipcMain.on("${ch}")`); },
        handle: (ch, fn) => { ipcHandlers[ch] = fn; log(`ipcMain.handle("${ch}")`); },
        removeAllListeners: () => {},
    },
    BrowserWindow: class BrowserWindow {
        constructor(opts) { this.webContents = { send: (ch, ...a) => {}, on: ()=>{}, once: ()=>{} }; }
        loadURL(u) { return Promise.resolve(); }
        on() {} once() {} show() {} close() {} isDestroyed() { return false; }
        static getAllWindows() { return []; }
        static fromWebContents() { return null; }
    },
    shell: { openExternal: () => Promise.resolve() },
    dialog: { showErrorBox: () => {}, showOpenDialog: () => Promise.resolve({canceled:true}) },
    Menu: { setApplicationMenu: ()=>{}, buildFromTemplate: ()=>({}) },
    Tray: class Tray { constructor(){ } on(){} setContextMenu(){} setToolTip(){} },
    nativeImage: { createFromPath: ()=>({}) },
    screen: { getPrimaryDisplay: ()=>({workAreaSize:{width:1920,height:1080}}) },
    net: { request: ()=>{ const r=new EventEmitter(); r.on=r.on.bind(r); r.end=()=>{}; return r; } },
    session: { defaultSession: { setProxy: ()=>Promise.resolve(), webRequest: { onBeforeSendHeaders: ()=>{} } } },
    powerMonitor: new EventEmitter(),
    autoUpdater: new EventEmitter(),
    systemPreferences: {},
};
mockElectron.app.commandLine = { appendSwitch: ()=>{} };

// Intercept electron module
const _origLoad = Module._load;
Module._load = function(id, parent, isMain) {
    if (id === 'electron') {
        log('electron module requested, returning mock');
        return mockElectron;
    }
    return _origLoad.apply(this, arguments);
};

log('Electron mock ready, loading bytecode...');
const EXTRACT_DIR = 'C:/Users/dell/Desktop/maps/skadi_extracted';
process.chdir(path.join(EXTRACT_DIR, 'out/main'));

// Set up process.env as Electron would
process.env.ELECTRON_NO_ATTACH_CONSOLE = '1';

try {
    require(path.join(EXTRACT_DIR, 'out/main/bytecode-loader.cjs'));
    log('bytecode-loader OK');
    const mainMod = require(path.join(EXTRACT_DIR, 'out/main/index.jsc'));
    log('index.jsc loaded! exports: ' + Object.keys(mainMod || {}).join(', '));

    // Check what IPC handlers were registered
    log('IPC handlers registered: ' + Object.keys(ipcHandlers).join(', '));

} catch(e) {
    log('ERROR loading bytecode: ' + e.message);
    // Print first missing module
    if (e.code === 'MODULE_NOT_FOUND') {
        log('Missing: ' + e.requireStack?.join(' -> ') || e.message);
    }
    log(e.stack?.split('\n').slice(0,5).join('\n'));
}

log('Done');
