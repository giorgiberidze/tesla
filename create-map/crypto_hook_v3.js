// Crypto Hook v3: comprehensive logging
// Run: NODE_OPTIONS="--require C:/Users/dell/Desktop/maps/crypto_hook_v3.js" "C:/Program Files/skadi/skadi.exe"
const fs = require('fs');
const LOG = 'C:/Users/dell/Desktop/maps/crypto_calls.log';
fs.writeFileSync(LOG, '=== CRYPTO HOOK ACTIVE ' + new Date().toISOString() + ' ===\n');

function log(s) {
    const line = '[' + new Date().toISOString() + '] ' + s + '\n';
    fs.appendFileSync(LOG, line);
}

const crypto = require('crypto');

// Wrap every crypto function that could be used for signing
function wrapFn(name, orig) {
    return function() {
        const args = Array.from(arguments);
        const argStr = args.map(a => {
            if (Buffer.isBuffer(a)) return '<Buf(' + a.length + ') ' + a.slice(0, 16).toString('hex') + '>';
            if (a && typeof a === 'object' && a.type) return '<Key:' + a.type + '>';
            if (a && typeof a === 'object' && a.export) return '<KeyObj>';
            if (typeof a === 'string') return JSON.stringify(a.length > 60 ? a.slice(0,60)+'...' : a);
            return String(a).slice(0, 50);
        }).join(', ');
        log('crypto.' + name + '(' + argStr + ')');

        const result = orig.apply(this, arguments);

        // Wrap result methods
        if (result && typeof result === 'object') {
            var methods = ['update', 'sign', 'verify', 'digest', 'final', 'getAuthTag'];
            methods.forEach(function(m) {
                if (typeof result[m] === 'function') {
                    var origM = result[m].bind(result);
                    result[m] = function() {
                        var a2 = Array.from(arguments);
                        var s2 = a2.map(function(x) {
                            if (Buffer.isBuffer(x)) return '<Buf(' + x.length + ') ' + x.slice(0,16).toString('hex') + '>';
                            return JSON.stringify(String(x).slice(0, 40));
                        }).join(', ');
                        log('  .' + m + '(' + s2 + ')');
                        var r2 = origM.apply(this, arguments);
                        if (Buffer.isBuffer(r2)) {
                            log('  => <Buf(' + r2.length + ') ' + r2.toString('hex') + '>');
                        } else if (typeof r2 === 'boolean') {
                            log('  => ' + r2);
                        }
                        return r2;
                    };
                }
            });
        } else if (Buffer.isBuffer(result)) {
            log('  => <Buf(' + result.length + ') ' + result.toString('hex') + '>');
        }

        return result;
    };
}

var toHook = ['createSign', 'createVerify', 'createHmac', 'createHash',
              'sign', 'verify', 'createCipheriv', 'createDecipheriv',
              'scrypt', 'scryptSync', 'pbkdf2', 'pbkdf2Sync', 'randomBytes'];

toHook.forEach(function(name) {
    if (typeof crypto[name] === 'function') {
        crypto[name] = wrapFn(name, crypto[name]);
        log('hooked: ' + name);
    }
});

log('All crypto functions hooked. Start Skadi and install a local navigation file.');
log('This log will capture all crypto calls made during the install process.');
