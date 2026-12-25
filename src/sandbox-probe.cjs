'use strict';
// Preloaded ONLY inside a hardened, network-disabled, read-only container by `prlock --sandbox-trace`.
// Logs attempted filesystem, network, DNS, and child-process actions as structured PRLOCK_TRACE lines.

const emit = (kind, detail) => {
  try {
    process.stderr.write(`PRLOCK_TRACE:${JSON.stringify({ kind, detail: String(detail ?? '').slice(0, 200) })}\n`);
  } catch {
    // ignore logging failure
  }
};

const SENSITIVE_PATH_RE = /(?:\.ssh|\.aws|\.npmrc|\.pypirc|id_rsa|credentials|keychain|\/etc\/shadow|\/etc\/passwd)/i;

try {
  const fs = require('node:fs');
  for (const fn of ['readFile', 'readFileSync', 'open', 'openSync']) {
    if (typeof fs[fn] === 'function') {
      const orig = fs[fn].bind(fs);
      fs[fn] = function (p, ...rest) {
        if (SENSITIVE_PATH_RE.test(String(p))) emit('sensitive_file', `${fn}:${p}`);
        return orig(p, ...rest);
      };
    }
  }
} catch {}

try {
  const cp = require('node:child_process');
  for (const fn of ['exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync']) {
    if (typeof cp[fn] === 'function') {
      const orig = cp[fn].bind(cp);
      cp[fn] = function (cmd, ...rest) {
        emit('child_process', `${fn}:${cmd}`);
        return orig(cmd, ...rest);
      };
    }
  }
} catch {}

try {
  const net = require('node:net');
  const origConnect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function (...args) {
    emit('network_connect', JSON.stringify(args[0]).slice(0, 120));
    return origConnect.apply(this, args);
  };
} catch {}

try {
  const dns = require('node:dns');
  for (const fn of ['lookup', 'resolve']) {
    if (typeof dns[fn] === 'function') {
      const orig = dns[fn].bind(dns);
      dns[fn] = function (host, ...rest) {
        emit('dns_lookup', `${fn}:${host}`);
        return orig(host, ...rest);
      };
    }
  }
} catch {}
