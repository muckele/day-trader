'use strict';
// Task 22c (ruling S2-R97 A): every Node role entry loads in the environment the bootstrap execs it with: an empty
// environment (confinement.py exec_pinned: execve(pin, argv, {})) and no home directory (the role uids have no
// /etc/passwd entry, so libuv's uv_os_homedir and Node's os.homedir() fail: Task 21 boot 3). Each entry is required in
// a child of this same pinned Node with env {} and a preload that makes os.homedir and os.userInfo throw; requiring
// it does not run main() (require.main !== module), so only module loading is under test, as before WAITING.
//
// Playwright is not installed offline, so the preload stands in for require('playwright') with the one load-time
// computation Task 21 boot 3 found reaching os.homedir(): playwright-core 1.58.2's registryDirectory
// (lib/server/registry/index.js:470-492, as the boot 3 diagnosis reads it; not transcribed here). The real package is
// never executed on the Mac.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..', '..');
const ENTRIES = ['guest/controller.cjs', 'guest/verifier.cjs', 'guest/browser-worker.cjs'];

const PRELOAD = `'use strict';
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');
function noHome() {
  const error = new Error('uv_os_homedir returned ENOENT (no such file or directory)');
  error.code = 'ERR_SYSTEM_ERROR';
  throw error;
}
os.homedir = noHome;
os.userInfo = noHome;
// The stand-in for require('playwright'): the registry's load-time directory, then an empty chromium.
const standIn = path.join(__dirname, 'playwright-stand-in.cjs');
const resolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  return request === 'playwright' ? standIn : resolve.call(this, request, ...rest);
};
`;
const STAND_IN = `'use strict';
const os = require('node:os');
const path = require('node:path');
// registryDirectory, as Task 21 boot 3's diagnosis reads registry/index.js:470-492: PLAYWRIGHT_BROWSERS_PATH '0' is the
// package's own .local-browsers; another value is used as given, a relative one resolved against the working
// directory (:489-491); unset, XDG_CACHE_HOME or os.homedir()/.cache on Linux (:480).
const registryDirectory = (() => {
  const configured = process.env.PLAYWRIGHT_BROWSERS_PATH;
  let result;
  if (configured === '0') result = path.join(__dirname, '.local-browsers');
  else if (configured) result = configured;
  else result = path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache'), 'ms-playwright');
  return path.isAbsolute(result) ? result : path.resolve(process.cwd(), result);
})();
module.exports = { chromium: Object.freeze({}), registryDirectory };
`;

function sandbox() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'role-entry-load-'));
  fs.writeFileSync(path.join(dir, 'preload.cjs'), PRELOAD);
  fs.writeFileSync(path.join(dir, 'playwright-stand-in.cjs'), STAND_IN);
  return dir;
}

function load(dir, entry, env = {}) {
  const target = path.join(ROOT, entry);
  return spawnSync(process.execPath, ['-r', path.join(dir, 'preload.cjs'), '-e', `require(${JSON.stringify(target)})`],
                   { env, cwd: dir, encoding: 'utf8', timeout: 30000 });
}

test('role_entries_load_with_an_empty_environment_and_no_home_directory', () => {
  const dir = sandbox();
  try {
    // The fixture's own control: the stand-in reaches os.homedir() when nothing pins the registry, so a load that
    // passes below is not a load that never reached it.
    const control = spawnSync(process.execPath, ['-r', path.join(dir, 'preload.cjs'), '-e', "require('playwright')"],
                              { env: {}, cwd: dir, encoding: 'utf8', timeout: 30000 });
    assert.notEqual(control.status, 0, 'the stand-in must fail without a pinned registry location');
    assert.match(control.stderr, /ERR_SYSTEM_ERROR|uv_os_homedir/);
    for (const entry of ENTRIES) {
      const result = load(dir, entry);
      assert.equal(result.status, 0, `${entry} failed to load with env {} and no home directory: ` +
                   String(result.stderr).split('\n').filter(Boolean).slice(0, 3).join(' | '));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('browser_worker_pins_the_playwright_registry_before_requiring_playwright', () => {
  const src = fs.readFileSync(path.join(ROOT, 'guest/browser-worker.cjs'), 'utf8');
  const code = src.split('\n').filter(line => !line.trim().startsWith('//')).join('\n');
  const assignments = [...code.matchAll(/process\.env\.PLAYWRIGHT_BROWSERS_PATH\s*=\s*([^;\n]+);/g)];
  assert.equal(assignments.length, 1, 'exactly one PLAYWRIGHT_BROWSERS_PATH assignment');
  assert.equal(assignments[0][1].trim(), "'0'", "the value is playwright's own '0' (its package's .local-browsers)");
  const required = code.indexOf("require('playwright')");
  assert.ok(required > 0 && assignments[0].index < required, 'the assignment precedes the first require of playwright');
  assert.equal(code.indexOf("require('playwright')", required + 1), -1, 'playwright is required once');
  // It reads no home-directory source itself (Chromium's launch env names HOME and XDG_CACHE_HOME as values it sets).
  for (const read of ['process.env.HOME', 'process.env.XDG_CACHE_HOME', 'homedir(', 'userInfo(']) {
    assert.equal(code.includes(read), false, `browser-worker.cjs reads ${read}`);
  }
});
