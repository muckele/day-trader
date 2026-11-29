'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const GUEST = path.join(__dirname, '..', '..', 'guest');
const load = name => require(path.join(GUEST, name));
const source = name => fs.readFileSync(path.join(GUEST, name), 'utf8');
const requires = src => [...src.matchAll(/require\('([^']+)'\)/g)].map(m => m[1]).sort();

const ROLES = [['CONTROLLER', 'a'], ['BROWSER', 'b'], ['VERIFIER', 'c'], ['PROXY', 'd']];
function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return JSON.stringify(v);
}
function frame(value) {
  const body = Buffer.from(canonical(value), 'ascii'), prefix = Buffer.alloc(4);
  prefix.writeUInt32BE(body.length);
  return Buffer.concat([prefix, body]);
}
function initBytes() {
  return frame({
    version: 1, kind: 'BOOTSTRAP_INIT',
    binding: { version: 1, runId: '1'.repeat(32), manifestDigest: '2'.repeat(64), configIdentity: '3'.repeat(64), rolePolicyDigest: '4'.repeat(64), epoch: 1, expiresAtMs: 4000000000000 },
    channelKeyHex: '5'.repeat(64),
    roles: ROLES.map(([role, c], i) => ({ role, childId: String(i + 1).repeat(32).replace(/[0-9]/g, c), pipeId: c.repeat(31) + String(i) })),
  });
}
function eof() { return Object.assign(new Error('CHANNEL_EOF'), { code: 'CHANNEL_EOF' }); }

// A fake descriptor table. stat() calls are recorded in order and held until released.
function fakeFs() {
  const trace = [], writes = [], closed = [], held = [];
  const fsBinding = {
    promises: { stat(p) { trace.push('stat'); assert.equal(p, '/proc/self'); return new Promise(resolve => held.push(resolve)); } },
    writeSync(fd, bytes, start, length) {
      assert.equal(fd, 4);
      const text = Buffer.from(bytes.subarray(start, start + length)).toString('ascii');
      writes.push(text); trace.push('write:' + text.trim()); return length;
    },
    closeSync(fd) { closed.push(fd); },
  };
  return { fsBinding, trace, writes, closed, release() { while (held.length) held.shift()({}); } };
}
function fakeReader(frames = []) {
  const queue = [...frames], waiters = []; let terminal = null, closed = 0;
  return {
    read() { if (queue.length) return Promise.resolve(queue.shift()); if (terminal) return Promise.reject(terminal); return new Promise((resolve, reject) => waiters.push({ resolve, reject })); },
    drain() { return []; },
    close() { closed++; },
    stop() { terminal = eof(); while (waiters.length) waiters.shift().reject(terminal); },
    push(bytes) { const w = waiters.shift(); if (w) w.resolve(bytes); else queue.push(bytes); },
    get closed() { return closed; },
  };
}
const tick = () => new Promise(resolve => setImmediate(resolve));
const CLOCK = { sample: () => [Date.now(), Number(process.hrtime.bigint() / 1000000n)] };

test('controller writes WAITING only after the pool warm-up resolves', async () => {
  const { inheritedMain } = load('controller.cjs'), f = fakeFs(), reader = fakeReader([initBytes()]);
  const main = inheritedMain(['--inherited'], { fs: f.fsBinding, reader, clock: CLOCK, platform: 'linux', arch: 'arm64', uid: 10001, bind: async () => ({}) });
  await tick();
  assert.deepEqual(f.trace, ['stat', 'stat', 'stat', 'stat']);
  assert.deepEqual(f.writes, []);
  f.release(); await tick(); reader.stop();
  assert.equal(await main, 0);
  assert.deepEqual(f.trace, ['stat', 'stat', 'stat', 'stat', 'write:WAITING']);
});

test('controller binds BOOTSTRAP_INIT and enters SERVICE', async () => {
  const { inheritedMain } = load('controller.cjs'), f = fakeFs(), reader = fakeReader([initBytes()]), state = { lifecycle: 'NEW' };
  const calls = { bindBootstrapComposition: 0 }; let seen;
  const bind = async (channel, binding, clock, budget) => {
    calls.bindBootstrapComposition++;
    seen = { facts: channel.audit(), first: await channel.read(), binding, clock, budget };
    return {};
  };
  const main = inheritedMain(['--inherited'], { fs: f.fsBinding, reader, clock: CLOCK, platform: 'linux', arch: 'arm64', uid: 10001, bind, state });
  await tick(); f.release(); await tick(); await tick();
  assert.equal(calls.bindBootstrapComposition, 1);
  assert.equal(state.lifecycle, 'SERVICE');
  assert.equal(seen.facts.role, 'CONTROLLER');
  assert.equal(seen.facts.roles.length, 4);
  assert.deepEqual(seen.first, initBytes());
  assert.equal(seen.binding.runId, '1'.repeat(32));
  assert.equal(seen.clock, CLOCK);
  assert.equal(typeof seen.budget.remaining, 'function');
  reader.stop();
  assert.equal(await main, 0);
});

test('controller binds through the real composition binder', async () => {
  const { inheritedMain } = load('controller.cjs'), f = fakeFs(), reader = fakeReader([initBytes()]), state = { lifecycle: 'NEW' };
  const main = inheritedMain(['--inherited'], { fs: f.fsBinding, reader, clock: CLOCK, platform: 'linux', arch: 'arm64', uid: 10001, state });
  await tick(); f.release(); await tick(); await tick();
  assert.equal(state.lifecycle, 'SERVICE');
  reader.stop();
  assert.equal(await main, 0);
});

test('controller serves only STOP: any other frame fails and STOP exits 0', async () => {
  const { inheritedMain } = load('controller.cjs');
  let f = fakeFs(), reader = fakeReader([initBytes()]);
  let main = inheritedMain(['--inherited'], { fs: f.fsBinding, reader, clock: CLOCK, platform: 'linux', arch: 'arm64', uid: 10001, bind: async () => ({}) });
  await tick(); f.release(); await tick(); await tick();
  let done = false; main.then(() => { done = true; });
  await tick(); assert.equal(done, false, 'the controller stays in SERVICE until STOP');
  reader.push(frame({ action: 'ANYTHING' }));
  assert.equal(await main, 1);
  assert.deepEqual(f.closed, [3, 4]);
  assert.equal(reader.closed, 1);
  f = fakeFs(); reader = fakeReader([initBytes()]);
  main = inheritedMain(['--inherited'], { fs: f.fsBinding, reader, clock: CLOCK, platform: 'linux', arch: 'arm64', uid: 10001, bind: async () => ({}) });
  await tick(); f.release(); await tick(); reader.stop();
  assert.equal(await main, 0);
  assert.deepEqual(f.closed, [3, 4]);
});

test('verifier stays WAITING until STOP then exits 0', async () => {
  const { inheritedMain } = load('verifier.cjs'), f = fakeFs(), reader = fakeReader();
  const main = inheritedMain(['--inherited'], { fs: f.fsBinding, reader, platform: 'linux', arch: 'arm64', uid: 10003 });
  await tick();
  assert.deepEqual(f.trace, ['stat', 'stat', 'stat', 'stat']);
  f.release(); await tick(); await tick();
  assert.deepEqual(f.trace, ['stat', 'stat', 'stat', 'stat', 'write:WAITING']);
  let done = false; main.then(() => { done = true; });
  await tick(); assert.equal(done, false, 'the verifier stays WAITING until STOP');
  reader.stop();
  assert.equal(await main, 0);
  assert.deepEqual(f.closed, [3, 4]);
  assert.equal(reader.closed, 1);
});

test('verifier treats any received frame as a failure', async () => {
  const { inheritedMain } = load('verifier.cjs'), f = fakeFs(), reader = fakeReader();
  const main = inheritedMain(['--inherited'], { fs: f.fsBinding, reader, platform: 'linux', arch: 'arm64', uid: 10003 });
  await tick(); f.release(); await tick(); await tick();
  reader.push(frame({ action: 'ANYTHING' }));
  assert.equal(await main, 1);
});

test('wrong uid or arguments return nonzero before any write', async () => {
  for (const [name, uid, wrong] of [['controller.cjs', 10001, 10002], ['verifier.cjs', 10003, 10001]]) {
    const { inheritedMain } = load(name), f = fakeFs(), reader = fakeReader([initBytes()]);
    const good = { fs: f.fsBinding, reader, clock: CLOCK, platform: 'linux', arch: 'arm64', uid, bind: async () => ({}) };
    assert.equal(await inheritedMain(['--inherited'], { ...good, uid: wrong }), 1);
    assert.equal(await inheritedMain(['--inherited'], { ...good, platform: 'darwin' }), 1);
    assert.equal(await inheritedMain(['--inherited'], { ...good, arch: 'x64' }), 1);
    assert.equal(await inheritedMain([], good), 64);
    assert.equal(await inheritedMain(['--inherited', 'extra'], good), 64);
    assert.deepEqual(f.writes, []);
    assert.deepEqual(f.trace, []);
  }
});

test('a failed warm-up stat writes no WAITING', async () => {
  for (const [name, uid] of [['controller.cjs', 10001], ['verifier.cjs', 10003]]) {
    const { inheritedMain } = load(name), f = fakeFs();
    f.fsBinding.promises.stat = () => Promise.reject(new Error('EIO'));
    assert.equal(await inheritedMain(['--inherited'], { fs: f.fsBinding, reader: fakeReader([initBytes()]), clock: CLOCK, platform: 'linux', arch: 'arm64', uid, bind: async () => ({}) }), 1);
    assert.deepEqual(f.writes, []);
  }
});

test('sources require only node: built-ins and ./role-ports.cjs', () => {
  assert.deepEqual(requires(source('controller.cjs')), ['./role-ports.cjs', 'node:fs']);
  assert.deepEqual(requires(source('verifier.cjs')), ['node:fs']);
  for (const name of ['controller.cjs', 'verifier.cjs']) {
    assert.doesNotMatch(source(name), /child_process|\bspawn\b|\bexec(Sync|File)?\(|\bfork\(|worker_threads|import\(/);
  }
});

test('the browser worker warms the thread pool before WAITING', () => {
  const src = source('browser-worker.cjs');
  const main = src.slice(src.indexOf('async function inheritedMain'), src.indexOf('function systemBindings'));
  const stats = main.match(/promises\.stat\('\/proc\/self'\)/g) || [];
  assert.equal(stats.length, 1);
  assert.match(main, /length:\s*4\b/);
  assert.ok(main.indexOf("promises.stat('/proc/self')") < main.indexOf("'WAITING\\n'"), 'the warm-up precedes WAITING');
  assert.ok(main.indexOf('await Promise.all') < main.indexOf("'WAITING\\n'"), 'the warm-up is awaited before WAITING');
});
