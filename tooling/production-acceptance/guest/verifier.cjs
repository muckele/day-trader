'use strict';
// Minimal VERIFIER role (Stage 2 Task 8, S2-D1). It warms the thread pool, writes WAITING and
// waits. STOP is EOF on FD3 (no new frame; X30). It receives nothing: any frame is a failure.

const ROLE_ID = 10003;

function fail(code) { throw Object.assign(new Error(code), { code }); }
function eofError() { return Object.assign(new Error('CHANNEL_EOF'), { code: 'CHANNEL_EOF' }); }
// C10-38: see controller.cjs. The pool is created and awaited before WAITING.
async function warmThreadPool(fs) {
  await Promise.all(Array.from({ length: 4 }, () => fs.promises.stat('/proc/self')));
}
function writeExactly(fs, fd, bytes) {
  let offset = 0;
  while (offset < bytes.length) {
    const count = fs.writeSync(fd, bytes, offset, bytes.length - offset);
    if (!Number.isSafeInteger(count) || count < 1) fail('CHANNEL_EOF');
    offset += count;
  }
}
function inheritedReader(fs, fd = 3) {
  if (typeof fs.createReadStream !== 'function') fail('CHANNEL_DENIED');
  const stream = fs.createReadStream(null, { fd, autoClose: false }), waiters = [];
  let terminal, received = false;
  function settle(error) { if (terminal) return; terminal = error || eofError(); while (waiters.length) waiters.shift().reject(terminal); }
  stream.on('data', () => { received = true; settle(Object.assign(new Error('FRAME_DENIED'), { code: 'FRAME_DENIED' })); });
  stream.on('error', settle); stream.on('end', () => settle());
  return Object.freeze({
    read() { if (terminal) return Promise.reject(terminal); return new Promise((resolve, reject) => waiters.push({ resolve, reject })); },
    close() { stream.destroy(); },
    get received() { return received; },
  });
}

async function inheritedMain(args, bindings) {
  if (!Array.isArray(args) || args.length !== 1 || args[0] !== '--inherited') return 64;
  if (!bindings || bindings.platform !== 'linux' || bindings.arch !== 'arm64' || bindings.uid !== ROLE_ID || !bindings.fs) return 1;
  let reader;
  try {
    await warmThreadPool(bindings.fs);
    writeExactly(bindings.fs, 4, Buffer.from('WAITING\n', 'ascii'));
    reader = bindings.reader || inheritedReader(bindings.fs);
    try { await reader.read(); return 1; } catch (error) { return error && error.code === 'CHANNEL_EOF' ? 0 : 1; }
  } catch { return 1; }
  finally { try { reader?.close(); } catch {} for (const fd of [3, 4]) try { bindings.fs.closeSync(fd); } catch {} }
}
function systemBindings() {
  const fs = require('node:fs');
  return Object.freeze({ fs, platform: process.platform, arch: process.arch, uid: typeof process.getuid === 'function' ? process.getuid() : -1 });
}
async function main(args = process.argv.slice(2)) { return inheritedMain(args, systemBindings()); }

module.exports = Object.freeze({ inheritedMain, main });
if (require.main === module) main().then(code => { process.exitCode = code; }, () => { process.exitCode = 1; });
