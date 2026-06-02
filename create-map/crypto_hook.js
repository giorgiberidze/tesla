// Crypto hook v2 - directly mutate crypto module
const fs = require('fs');
const LOG = 'C:/Users/dell/Desktop/maps/crypto_hook_log.txt';
fs.writeFileSync(LOG, '=== Crypto Hook v2 Active ===\n' + new Date().toISOString() + '\n');

// Method 1: Mutate crypto directly
const crypto = require('crypto');

function wrapFn(name, origFn) {
    return function(...args) {
        const argStr = args.map(a => {
            if (Buffer.isBuffer(a)) return `<Buf(${a.length}) ${a.slice(0,8).toString('hex')}>`;
            if (a && a.export) return `<KeyObj>`;
            if (typeof a === 'string') return JSON.stringify(a.length > 60 ? a.slice(0,60)+'...' : a);
            return String(a).slice(0,50);
        }).join(', ');
        fs.appendFileSync(LOG, `[${new Date().toISOString()}] crypto.${name}(${argStr})\n`);
        const res = origFn.apply(this, args);
        if (res && typeof res === 'object') {
            ['update','sign','verify','digest','final'].forEach(m => {
                if (typeof res[m] === 'function') {
                    const om = res[m].bind(res);
                    res[m] = function(...a2) {
                        const s = a2.map(x => {
                            if (Buffer.isBuffer(x)) return `<Buf(${x.length}) ${x.slice(0,16).toString('hex')}>`;
                            return JSON.stringify(String(x).slice(0,40));
                        }).join(', ');
                        fs.appendFileSync(LOG, `  .${m}(${s})\n`);
                        const r2 = om(...a2);
                        if (Buffer.isBuffer(r2)) {
                            fs.appendFileSync(LOG, `  => <Buf(${r2.length}) ${r2.toString('hex')}>\n`);
                        }
                        return r2;
                    };
                }
            });
        }
        return res;
    };
}

const fnsToPatch = ['createSign','createVerify','createHmac','createHash','sign','verify',
                     'scrypt','pbkdf2Sync','randomBytes'];
fnsToPatch.forEach(name => {
    if (typeof crypto[name] === 'function') {
        crypto[name] = wrapFn(name, crypto[name]);
    }
});

// Method 2: Also hook Module._load for future requires
const Module = require('module');
const _load = Module._load;
Module._load = function(id) {
    if (id === 'crypto' || id === 'node:crypto') {
        fs.appendFileSync(LOG, `[LOAD] crypto required from ${arguments[1]?.filename || 'unknown'}\n`);
    }
    return _load.apply(this, arguments);
};

fs.appendFileSync(LOG, 'Hook setup complete\n');
