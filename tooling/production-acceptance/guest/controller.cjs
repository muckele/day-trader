'use strict';
// Minimal CONTROLLER role (Stage 2 Task 8, S2-D1). It binds BOOTSTRAP_INIT, enters SERVICE
// and serves only STOP. STOP is EOF on FD3 (no new frame; X30). It launches nothing.
const { bindBootstrapComposition } = require('./role-ports.cjs');

const ROLE_ID = 10001;
const ROLE_ORDER = Object.freeze(['CONTROLLER', 'BROWSER', 'VERIFIER', 'PROXY']);
const HEX32 = /^[0-9a-f]{32}$/, HEX64 = /^[0-9a-f]{64}$/;

function fail(code) { throw Object.assign(new Error(code), { code }); }
function eofError() { return Object.assign(new Error('CHANNEL_EOF'), { code: 'CHANNEL_EOF' }); }
function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return JSON.stringify(v);
}
// C10-38: libuv starts its worker threads lazily on the first pool request. Every Node role
// makes that request, and awaits it, before WAITING, so no thread is created after the
// event source installs.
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
  const stream = fs.createReadStream(null, { fd, autoClose: false }), queue = [], waiters = [];
  let pending = Buffer.alloc(0), terminal;
  function settle(error) { if (terminal) return; terminal = error || eofError(); while (waiters.length) waiters.shift().reject(terminal); }
  stream.on('data', chunk => {
    if (terminal || !Buffer.isBuffer(chunk)) return settle(Object.assign(new Error('FRAME_DENIED'), { code: 'FRAME_DENIED' }));
    pending = Buffer.concat([pending, chunk]);
    while (pending.length >= 4) {
      const length = pending.readUInt32BE();
      if (length < 1 || length > 16384) return settle(Object.assign(new Error('FRAME_DENIED'), { code: 'FRAME_DENIED' }));
      if (pending.length < length + 4) break;
      const frame = Buffer.from(pending.subarray(0, length + 4)); pending = pending.subarray(length + 4);
      const waiter = waiters.shift(); if (waiter) waiter.resolve(frame); else queue.push(frame);
    }
  });
  stream.on('error', settle); // A partial frame at EOF is a truncated frame, never a clean STOP (I1).
  stream.on('end', () => settle(pending.length ? Object.assign(new Error('FRAME_DENIED'), { code: 'FRAME_DENIED' }) : undefined));
  return Object.freeze({
    read() { if (queue.length) return Promise.resolve(queue.shift()); if (terminal) return Promise.reject(terminal); return new Promise((resolve, reject) => waiters.push({ resolve, reject })); },
    drain() { return queue.splice(0); },
    close() { stream.destroy(); },
  });
}
function decodeInit(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 5 || bytes.readUInt32BE() !== bytes.length - 4) fail('CHANNEL_DENIED');
  const text = bytes.subarray(4).toString('ascii'); let value;
  try { value = JSON.parse(text); } catch { fail('CHANNEL_DENIED'); }
  if (canonical(value) !== text) fail('CHANNEL_DENIED');
  if (!value || value.version !== 1 || value.kind !== 'BOOTSTRAP_INIT' || !HEX64.test(value.channelKeyHex) ||
      !value.binding || typeof value.binding !== 'object' || !Array.isArray(value.roles) || value.roles.length !== ROLE_ORDER.length) fail('CHANNEL_DENIED');
  value.roles.forEach((row, i) => {
    if (!row || row.role !== ROLE_ORDER[i] || !HEX32.test(row.childId) || !HEX32.test(row.pipeId)) fail('CHANNEL_DENIED');
  });
  return value;
}
function controllerChannel(fs, reader, init, initBytes) {
  const command = Object.freeze({ fd: 3 }), result = Object.freeze({ fd: 4 }), queue = [initBytes], first = init.roles[0];
  return {
    audit: () => Object.freeze({ role: 'CONTROLLER', childId: first.childId, pipeId: first.pipeId, channelKeyHex: init.channelKeyHex,
      binding: init.binding, roles: init.roles, command, result }),
    async read() { return queue.length ? queue.shift() : reader.read(); },
    async write(bytes) { writeExactly(fs, 4, bytes); },
    drain() { return reader.drain(); },
  };
}
// The one cleanup end starts at the first terminal event (E7); a routine read never allocates it.
function cleanupBudget() {
  let end = null;
  const monotonic = () => Number(process.hrtime.bigint() / 1000000n);
  const start = () => { if (end === null) end = monotonic() + 60000; return end; };
  return {
    get deadline() { return end; },
    startTerminal() { return Math.max(0, start() - monotonic()); },
    remaining() { if (end === null) fail('CLEANUP_NOT_STARTED'); return Math.max(0, end - monotonic()); },
    clamp(value) { if (!Number.isSafeInteger(value) || value < 0) fail('CLEANUP_UNCERTAIN'); start(); end = Math.min(end, value); },
  };
}

async function inheritedMain(args, bindings) {
  if (!Array.isArray(args) || args.length !== 1 || args[0] !== '--inherited') return 64;
  if (!bindings || bindings.platform !== 'linux' || bindings.arch !== 'arm64' || bindings.uid !== ROLE_ID || !bindings.fs) return 1;
  let reader;
  try {
    await warmThreadPool(bindings.fs);
    writeExactly(bindings.fs, 4, Buffer.from('WAITING\n', 'ascii'));
    reader = bindings.reader || inheritedReader(bindings.fs);
    const bytes = await reader.read(), init = decodeInit(bytes);
    const clock = bindings.clock || Object.freeze({ sample: () => [Date.now(), Number(process.hrtime.bigint() / 1000000n)] });
    await (bindings.bind || bindBootstrapComposition)(controllerChannel(bindings.fs, reader, init, bytes), init.binding, clock, cleanupBudget());
    if (bindings.state) bindings.state.lifecycle = 'SERVICE';
    // SERVICE serves only STOP. Any frame is unexpected; only EOF is a clean stop.
    try { await reader.read(); return 1; } catch (error) { return error && error.code === 'CHANNEL_EOF' ? 0 : 1; }
  } catch { return 1; }
  finally { try { reader?.close(); } catch {} for (const fd of [3, 4]) try { bindings.fs.closeSync(fd); } catch {} }
}
function systemBindings() {
  const fs = require('node:fs');
  return Object.freeze({ fs, platform: process.platform, arch: process.arch, uid: typeof process.getuid === 'function' ? process.getuid() : -1 });
}
async function main(args = process.argv.slice(2)) { return inheritedMain(args, systemBindings()); }

module.exports = Object.freeze({ inheritedMain, main, inheritedReader, decodeInit, cleanupBudget });
if (require.main === module) main().then(code => { process.exitCode = code; }, () => { process.exitCode = 1; });
