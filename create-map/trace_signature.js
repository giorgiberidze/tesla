// Run with: ELECTRON_RUN_AS_NODE=1 "C:/Program Files/skadi/skadi.exe" trace_signature.js
// This loads the Skadi bytecode and intercepts the getSignature function

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const LOG = path.join(__dirname, 'signature_trace.log');

fs.writeFileSync(LOG, '=== Signature Tracer ===\n' + new Date().toISOString() + '\n');

// Patch crypto BEFORE loading bytecode
const origCreateSign = crypto.createSign.bind(crypto);
const origCreateVerify = crypto.createVerify.bind(crypto);
const origCreateHmac = crypto.createHmac.bind(crypto);
const origCreateHash = crypto.createHash.bind(crypto);
const origSign = crypto.sign.bind(crypto);
const origVerify = crypto.verify.bind(crypto);

function log(s) {
    const line = `[${new Date().toISOString()}] ${s}\n`;
    fs.appendFileSync(LOG, line);
    process.stderr.write(line);
}

function wrapUpdate(name, obj) {
    if (!obj || typeof obj !== 'object') return obj;
    ['update','sign','verify','digest','final'].forEach(m => {
        if (typeof obj[m] === 'function') {
            const orig = obj[m].bind(obj);
            obj[m] = function(...args) {
                const str = args.map(a => {
                    if (Buffer.isBuffer(a)) return `<Buf(${a.length}) ${a.slice(0,16).toString('hex')}>`;
                    if (typeof a === 'string') return JSON.stringify(a.slice(0,60));
                    return String(a).slice(0,60);
                }).join(', ');
                log(`  .${m}(${str})`);
                const r = orig(...args);
                if (Buffer.isBuffer(r)) log(`  => <Buf(${r.length}) ${r.toString('hex')}>`);
                return r;
            };
        }
    });
    return obj;
}

crypto.createSign = function(algo) {
    log(`createSign("${algo}")`);
    return wrapUpdate('sign', origCreateSign(algo));
};
crypto.createVerify = function(algo) {
    log(`createVerify("${algo}")`);
    return wrapUpdate('verify', origCreateVerify(algo));
};
crypto.createHmac = function(algo, key) {
    const keyStr = Buffer.isBuffer(key) ? `<Buf(${key.length}) ${key.slice(0,8).toString('hex')}>` : JSON.stringify(String(key).slice(0,30));
    log(`createHmac("${algo}", ${keyStr})`);
    return wrapUpdate('hmac', origCreateHmac(algo, key));
};
crypto.createHash = function(algo) {
    log(`createHash("${algo}")`);
    return wrapUpdate('hash', origCreateHash(algo));
};
crypto.sign = function(algo, data, key) {
    const dStr = Buffer.isBuffer(data) ? `<Buf(${data.length})>` : String(data).slice(0,30);
    const kStr = key?.export ? `<KeyObj>` : String(key).slice(0,30);
    log(`sign("${algo}", ${dStr}, ${kStr})`);
    const r = origSign(algo, data, key);
    if (Buffer.isBuffer(r)) log(`sign => <Buf(${r.length}) ${r.toString('hex')}>`);
    return r;
};
crypto.verify = function(algo, data, key, sig) {
    const dStr = Buffer.isBuffer(data) ? `<Buf(${data.length})>` : String(data).slice(0,30);
    const kStr = key?.export ? `<KeyObj>` : String(key).slice(0,30);
    log(`verify("${algo}", ${dStr}, ${kStr}, <sig>)`);
    const r = origVerify(algo, data, key, sig);
    log(`verify => ${r}`);
    return r;
};

log('Crypto patched. Loading bytecode...');

// Now load the bytecode using the same mechanism as Skadi
const APP_DIR = 'C:/Program Files/skadi/resources';
// The bytecode-loader sets up .jsc handling
const bcLoaderPath = path.join(APP_DIR, 'app.asar', 'out/main/bytecode-loader.cjs');
const jscPath = path.join(APP_DIR, 'app.asar', 'out/main/index.jsc');

// Actually, we need to load it from the extracted files for easier pathing
// Or we can use the asar-aware require

// Alternative: use the extracted files
const EXTRACT_DIR = 'C:/Users/dell/Desktop/maps/skadi_extracted';
const bcLoaderExtract = path.join(EXTRACT_DIR, 'out/main/bytecode-loader.cjs');
const jscExtract = path.join(EXTRACT_DIR, 'out/main/index.jsc');

log(`bytecode-loader: ${bcLoaderExtract}`);
log(`index.jsc: ${jscExtract}`);
log(`bytecode-loader exists: ${fs.existsSync(bcLoaderExtract)}`);
log(`index.jsc exists: ${fs.existsSync(jscExtract)}`);

// The bytecode is loaded relative to its directory
// We need to set __dirname context to match
process.chdir(path.join(EXTRACT_DIR, 'out/main'));

try {
    // Load the bytecode-loader first
    require(bcLoaderExtract);
    log('bytecode-loader loaded successfully');

    // Now require the bytecode
    const mainModule = require(jscExtract);
    log('index.jsc loaded successfully');
    log('Module exports: ' + Object.keys(mainModule || {}).join(', '));

    // Try to call getSignature if it's exported
    if (mainModule && typeof mainModule.getSignature === 'function') {
        log('getSignature found! Calling with EU map...');
        const euFile = 'C:/Users/dell/Desktop/maps/EU-2025.2-15162.ssq';
        const result = mainModule.getSignature(euFile);
        log(`getSignature result: ${JSON.stringify(result)}`);
    }

} catch(e) {
    log(`ERROR: ${e.message}`);
    log(e.stack);
}

log('Done. Check ' + LOG + ' for crypto calls.');
