'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
// Task 16: session.test.cjs and observation.test.cjs load this file for its harness
// (exported at the end). Its own tests register only when it is the test entry point.
const test = require.main === module ? require('node:test') : () => {};
const receipts = require('../../guest/receipts.cjs');
const budgetAPI = require('../../guest/budget.cjs');
const roles = require('../../guest/role-ports.cjs');
const { fixture: budgetFixture, A, policyAPI } = require('./budget.test.cjs');

const ROOT = path.resolve(__dirname, '../..');
const CONTROLLER = path.join(ROOT, 'guest/browser.cjs');
const WORKER = path.join(ROOT, 'guest/browser-worker.cjs');
const PACKAGE = path.join(ROOT, 'package.json');
const LOCK = path.join(ROOT, 'package-lock.json');
const RUN = '1'.repeat(32);
const KEY = '4'.repeat(64);
const FRONTEND = 'https://frontend.example.test';
const BACKEND = 'https://backend.example.test';
const INDEX_BODY = Buffer.from('<!doctype html><html><head><title>Day Trader</title></head><body><div id="root"></div></body></html>');
const INDEX_ASSET = Object.freeze({ path: '/index.html', body: INDEX_BODY, mime: 'text/html' });
const CSS_ASSET = Object.freeze({ path: '/static/css/main.css', body: Buffer.from('body{margin:0}'), mime: 'text/css' });
// P69: the pinned Chromium's default accept values (route-policy ACCEPT_VALUES).
const NAVIGATION_ACCEPT = 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7';
const NAVIGATION_ACCEPT_NO_SXG = 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8';
const STYLESHEET_ACCEPT = 'text/css,*/*;q=0.1';
const PATHS = Object.freeze({
  profile: '/run/acceptance/browser/profile',
  support: '/run/acceptance/browser/support',
  cache: '/run/acceptance/browser/cache',
  shm: '/dev/shm',
});
// Task 17: the synthetic backend's /api/readiness body (contract 2), shared by the fake and the tests.
const READINESS_CHECKS = Object.freeze(['ownerConfiguration', 'authenticationConfiguration', 'databaseConnected', 'ownerIdentity',
  'ownerSettings', 'persistence', 'paperMode', 'automationDisabled', 'schedulerSuppressed', 'paperDestination',
  'paperBindingConfiguration', 'paperCredentialConfiguration']);
function readinessBody(overrides = {}) {
  return {
    contractVersion: 2, profile: 'owner-paper-maintenance', runtimeReady: true, maintenanceReady: true,
    checks: Object.fromEntries(READINESS_CHECKS.map(name => [name, { status: 'pass' }])),
    automation: { enabled: false, isEnabled: false, liveEnabled: false, schedulerSuppressed: true, activationAuthorized: false },
    ...overrides,
  };
}
const B_PHASE = 'OBSERVE_BEFORE_RESTART', C_PHASE = 'OBSERVE_AFTER_RESTART';
// Task 17 (C9): the fixed SESSION_READINESS action that sets the readiness and owner gates for a phase.
function ready(session, phase = B_PHASE, sequence = 1) { return session.perform('SESSION_READINESS', { phase, sequence }); }

function controller() {
  assert.equal(fs.existsSync(CONTROLLER), true, 'browser controller contract is absent');
  // Task 16: one module instance per process. session.cjs and observation.cjs read
  // this instance's BrowserSession brand, so the require cache is no longer cleared.
  return require(CONTROLLER);
}

function worker(playwright, receiptAPI, bindBrowserWorkerChannel, globals = {}) {
  assert.equal(fs.existsSync(WORKER), true, 'browser worker contract is absent');
  const source = fs.readFileSync(WORKER, 'utf8');
  const module = { exports: {} };
  function localRequire(name) {
    if (name === 'playwright') return playwright;
    if (name === './receipts.cjs') return receiptAPI;
    if (name === './role-ports.cjs') return { bindBrowserWorkerChannel };
    // Task 17: the worker takes the single readiness predicate from observation.cjs.
    if (name === './observation.cjs') return require(path.join(ROOT, 'guest/observation.cjs'));
    if (name === '../package.json') return JSON.parse(fs.readFileSync(PACKAGE));
    return require(name);
  }
  // Task 22c (S2-R97 A): the worker pins PLAYWRIGHT_BROWSERS_PATH on process.env at load, so the context always has a
  // process; a test that needs the real one passes it in GLOBALS.
  vm.runInNewContext(source, {
    module, exports: module.exports, require: localRequire, Buffer, TextDecoder,
    URL, setTimeout, clearTimeout, queueMicrotask, process: { env: {} }, ...globals,
  }, { filename: WORKER });
  return module.exports;
}

function config(api, overrides = {}) {
  return {
    runBinding: {
      runId: RUN,
      manifestIdentity: '2'.repeat(64),
      configIdentity: '3'.repeat(64),
      expiresAt: 2_000_000,
      origins: { FRONTEND, BACKEND },
    },
    runtime: JSON.parse(JSON.stringify(api.RUNTIME_PINS)),
    paths: { ...PATHS },
    assetEntries: [{ path: '/static/js/main.js', hash: 'a'.repeat(64), size: 3, mime: 'application/javascript' }],
    ...overrides,
  };
}

function trustedConfig(api, overrides = {}) {
  const runId = overrides.runId || crypto.randomBytes(16).toString('hex');
  const routeFixture = budgetFixture({ runId, configIdentity: '3'.repeat(64), assetPath: '/static/js/main.js', assetBody: Buffer.from('abc') });
  const bundle = receipts.createBrowserAssetBundle(routeFixture.release, routeFixture.assets, routeFixture.trust,
    routeFixture.releaseBytes, routeFixture.assetBytes);
  return receipts.createBrowserControllerConfig(routeFixture.release, routeFixture.assets, routeFixture.trust, bundle, {
    runtime: overrides.runtime || JSON.parse(JSON.stringify(api.RUNTIME_PINS)),
    paths: overrides.paths || { ...PATHS },
  }, compositionBinding(runId));
}

function compositionBinding(runId, overrides = {}) {
  return { version: 1, runId, manifestDigest: '2'.repeat(64), configIdentity: '3'.repeat(64),
    rolePolicyDigest: '5'.repeat(64), epoch: 1, expiresAtMs: 200, ...overrides };
}

// Task 16 (T13 I-6, m-1): the worker's status facts are all four Uid and Gid fields,
// NoNewPrivs, the Seccomp mode and the Seccomp_filters depth; descriptor facts are the
// console, unattributed-socket, unreadable and control-pipe counts. Task 16c (P79): these are
// the worker's own startup self-check only; the bootstrap inspects the family.
const ROLE_IDS = Object.freeze([10002, 10002, 10002, 10002]);
function statusFacts(overrides = {}) {
  return { uids: ROLE_IDS, gids: ROLE_IDS, noNewPrivs: true, seccomp: 2, seccompFilters: 1,
    consoleFds: 0, unknownSocketFds: 0, unreadableFds: 0, unexpectedFds: 0, ...overrides };
}
function topology(overrides = {}) {
  return Object.freeze({
    version: 1, kind: 'TASK13_BROWSER_APPLICATION', runId: RUN, maxFrameBytes: 16384,
    ...statusFacts(), capabilities: 'EMPTY', procScope: 'BROWSER_FAMILY_ONLY', networkDeviceCount: 0,
    tmpfsPaths: Object.freeze(['/dev/shm', PATHS.cache, PATHS.profile, PATHS.support]),
    ...overrides,
  });
}
// Task 16c (P76): the bootstrap's clean answer to the controller's BROWSER_FAMILY request.
const FAMILY_ORDINALS = Object.freeze({ POST_LOAD: 2, FINAL: 3 });
function cleanFamily(point) { return { point, ordinal: FAMILY_ORDINALS[point], status: 'CLEAN', members: 5 }; }
function familyError(code = 'FAMILY_DENIED') { return Object.assign(new Error(code), { code }); }

function duplex(audit = topology(), options = {}) {
  const logs = [];
  function endpoint(label) {
    const queued = [];
    const readers = [];
    let peer,writing=false,nextWriteGate;
    const value = {
      audit: () => audit,
      async write(bytes) {
        if(options.strictWrites&&writing)throw Object.assign(new Error('FRAME_DENIED'),{code:'FRAME_DENIED'});
        writing=true;
        try {
        assert.ok(Buffer.isBuffer(bytes));
        if(nextWriteGate){const gate=nextWriteGate;nextWriteGate=null;await gate.promise;}
        if(options.strictWrites)await new Promise(resolve=>setImmediate(resolve));
        logs.push({ from: label, bytes: Buffer.from(bytes) });
        const copy = Buffer.from(bytes);
        const reader = peer.readers.shift();
        if (reader) reader(copy); else peer.queued.push(copy);
        } finally { writing=false; }
      },
      async read() {
        if (queued.length) return queued.shift();
        return new Promise(resolve => readers.push(resolve));
      },
      holdNextWrite(){if(nextWriteGate)throw new Error('write already held');let resolve;const promise=new Promise(yes=>{resolve=yes;});nextWriteGate={promise};return resolve;},
      queued, readers,
    };
    return { value, attach(other) { peer = other; } };
  }
  const controller = endpoint('controller'), worker = endpoint('worker');
  controller.attach(worker.value); worker.attach(controller.value);
  return { controller: controller.value, worker: worker.value, logs };
}

function decodedFrames(logs, from) {
  return logs.filter(row => row.from === from).map(row => JSON.parse(row.bytes.subarray(4).toString('ascii')));
}

const canonical = value => Array.isArray(value) ? '[' + value.map(canonical).join(',') + ']' :
  value && typeof value === 'object' ? '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}' : JSON.stringify(value);
function inheritedFrame(value) {
  const body=Buffer.from(canonical(value),'ascii'),prefix=Buffer.alloc(4);prefix.writeUInt32BE(body.length);return Buffer.concat([prefix,body]);
}
function browserBootstrapFrame(binding,key,sequence,action,payload,identity) {
  const bare={version:1,binding,sequence,role:'BROWSER',childId:identity.childId,pipeId:identity.pipeId,action,payload};
  const mac=crypto.createHmac('sha256',Buffer.from(key,'hex')).update('acceptance:bootstrap-composition:v1\0BROWSER:FROM_BOOTSTRAP\0'+canonical(bare)).digest('hex');
  return inheritedFrame({...bare,mac});
}

function fakePlaywright(options = {}) {
  const calls = {
    launch: [], persistent: [], contexts: [], pages: [], selectors: [], events: [],
    websocketCloses: 0, popupCloses: 0, browserCloses: 0, contextCloses: 0,
    assetBodies: 0, documentBodies: 0, routeFetches: 0,
  };
  const contextHandlers = {};
  let navigationCount = 0;
  const observationBodies = {
    '/api/robotrader/settings': { settings: { mode: 'paper', enabled: false, isEnabled: false, liveTradingExplicitlyEnabled: false } },
    '/api/robotrader/decisions?environment=paper&limit=25': { decisions: [] },
    '/api/robotrader/orders?environment=paper&limit=25': { orders: [] },
    '/api/robotrader/performance?environment=paper': {
      account: { id: 'paper-account', status: 'ACTIVE', cash: '100', equity: '100', buying_power: '100' },
      summary: { decisions: 0, submittedOrders: 0, filledOrders: 0, rejectedDecisions: 0, lastRunAt: null },
      positions: [], brokerError: null,
    },
    '/api/robotrader/audit?limit=25': { events: [] },
    '/api/robotrader/health': { mongo: { connected: true, status: 'connected' },
      alpaca: { paper: { connected: true, error: null, tradingBlocked: false, accountStatus: 'ACTIVE', buyingPower: 100 } },
      scheduler: { phase1WorkerEnabled: false } },
    '/api/robotrader/reconciliation-status?environment=paper': {
      summary: { total: 0, pending: 0, discrepancies: 0, lastReconciledAt: null },
      orders: [], latestDiscrepancies: [], historicalDiscrepancies: [],
    },
    '/api/paper-trades/account': { executionSource: 'alpaca-paper', broker: 'alpaca', accountId: 'paper-account',
      cash: 100, equity: 100, positionsValue: 0, dailyPnl: 0, totalPnl: null, positions: [] },
    '/api/paper-trades/equity': [],
    '/api/paper-trades/orders': [],
    '/api/paper-trades/trades': [],
    '/api/robotrader/notifications': { events: [], executionSource: 'alpaca-paper' },
    '/api/readiness': readinessBody(),
    ...(options.observationBodies || {}),
  };
  let context,currentUrl=FRONTEND+'/';
  function sectionRows(title) {
    if(title==='Recent strategy decisions')return Math.min(observationBodies['/api/robotrader/decisions?environment=paper&limit=25'].decisions.length,10);
    if(title==='RoboTrader orders')return Math.min(observationBodies['/api/robotrader/orders?environment=paper&limit=25'].orders.filter(row=>String(row.status).toLowerCase()!=='rejected').length,8);
    if(title==='Current positions')return Math.min(observationBodies['/api/robotrader/performance?environment=paper'].positions.length,8);
    if(title==='Recent RoboTrader events')return observationBodies['/api/robotrader/audit?limit=25'].events.length;
    if(title==='Broker/local order match')return Math.min(observationBodies['/api/robotrader/reconciliation-status?environment=paper'].orders.length,4);
    if(title==='Positions')return observationBodies['/api/paper-trades/account'].positions.length;
    if(title==='Recent Activity')return observationBodies['/api/paper-trades/orders'].length+observationBodies['/api/paper-trades/trades'].length;
    if(title==='Alpaca paper notification delivery')return observationBodies['/api/robotrader/notifications'].events.length;
    return 0;
  }
  function chartPath() {
    if(options.chartPath)return options.chartPath;
    return observationBodies['/api/paper-trades/equity'].map((row,index)=>(index?'L':'M')+index+','+(-Number(row.equity))).join('');
  }
  function hidden(title,value) {
    return options.hiddenText===value||options.hiddenSections?.includes(title);
  }
  function syntheticLocator(title,value) {
    const locator={
      async count(){if(options.missingText===value)return 0;return options.textCounts?.[value]??1;},
      first(){return this;},
      nth(){return this;},
      async isVisible(){return !hidden(title,value);},
      async waitFor(){if(hidden(title,value))throw new Error('hidden');},
      locator(selector){return syntheticCard(title,selector);},
      async getAttribute(name){return name==='d'&&!options.missingChart?chartPath():null;},
    };return locator;
  }
  function syntheticCard(title,selector) {
    return {
      async count(){
        if(selector==='path.recharts-line-curve')return options.missingChart?0:(observationBodies['/api/paper-trades/equity'].length?1:0);
        if(selector==='tbody tr'||selector==='.rt-panel'||selector==='.mt-5.space-y-3 > .rt-panel')return options.sectionCounts?.[title]??sectionRows(title);
        return 1;
      },
      first(){return this;},
      nth(){return this;},
      async isVisible(){return !options.hiddenRows?.includes(title);},
      async waitFor(){if(options.hiddenRows?.includes(title))throw new Error('hidden');},
      locator(next){return syntheticCard(title,next);},
      getByText(value,query){calls.selectors.push(['text',value,query,title]);return syntheticLocator(title,value);},
      async getAttribute(name){return name==='d'&&!options.missingChart?chartPath():null;},
    };
  }
  const page = {
    handlers: {},
    on(name, fn) { this.handlers[name] = fn; calls.events.push('page.on:' + name); },
    async goto(url, gotoOptions) {
      calls.events.push('goto:' + url);
      calls.goto = { url, options: gotoOptions };
      navigationCount++;
      if (options.initialRoute && navigationCount === 1) {
        let disposition;
        await calls.routeHandler({
          request: () => ({ method: () => 'GET', url: () => url,
            headers: () => ({ accept: options.navigationAccept || NAVIGATION_ACCEPT, 'user-agent': 'Chromium', 'sec-fetch-mode': 'navigate',
              'sec-fetch-dest': 'document', 'sec-fetch-site': 'none', 'sec-fetch-user': '?1', 'upgrade-insecure-requests': '1',
              'sec-ch-ua': '"Chromium";v="145"', 'sec-ch-ua-mobile': '?0', 'sec-ch-ua-platform': '"Linux"' }), postDataBuffer: () => null }),
          continue: async () => { disposition = 'CONTINUE'; }, abort: async () => { disposition = 'ABORT'; },
        });
        calls.initialRouteDisposition = disposition;
        // Like Playwright, an aborted navigation request rejects goto.
        if (disposition !== 'CONTINUE') throw Object.assign(new Error('net::ERR_FAILED at ' + url), { code: 'NAVIGATION_ABORTED' });
      }
      if (options.gotoError && navigationCount === 1) throw Object.assign(new Error('synthetic navigation failure'), { code: options.gotoError });
      if (options.gotoHang && navigationCount === 1) { calls.events.push('goto:hang'); options.gotoHang(); await new Promise(() => {}); }
      if (options.routeOnObservation && navigationCount > 1 && (options.routeOnObservation !== 'first' || navigationCount === 2)) {
        let disposition;
        await calls.routeHandler({
          request: () => ({ method: () => 'GET', url: () => url, headers: () => ({ accept: NAVIGATION_ACCEPT, 'sec-fetch-mode': 'navigate' }), postDataBuffer: () => null }),
          continue: async () => { disposition = 'CONTINUE'; }, abort: async () => { disposition = 'ABORT'; },
        });
        calls.observationRouteDispositions = [...(calls.observationRouteDispositions || []), disposition];
        if(disposition==='ABORT')throw Object.assign(new Error('synthetic navigation aborted: '+url),{code:'ROUTE_DENIED'});
      }
      if (contextHandlers.response && navigationCount === 1) {
        if (!options.noDocumentResponse) await contextHandlers.response({
          url: () => url, status: () => options.documentStatus || 200,
          body: async () => { calls.documentBodies++; return Buffer.from(options.documentBody || INDEX_BODY); },
          headers: () => ({ 'content-type': 'text/html' }),
        });
        for (const asset of options.subresources || []) await contextHandlers.response({
          url: () => FRONTEND + asset.path, status: () => 200, body: async () => Buffer.from(asset.body),
          headers: () => ({ 'content-type': asset.mime }),
        });
        await contextHandlers.response({ status: () => 200,
          url: () => (options.assetOrigin || FRONTEND) + '/static/js/main.js',
          body: async () => { calls.assetBodies++; return Buffer.from('abc'); },
          headers: () => ({ 'content-type': 'application/javascript' }),
        });
      }
      currentUrl=url;return { ok: () => true };
    },
    async evaluate(_callback,url) {
      calls.events.push('evaluate:'+url);
      if(options.evaluateHang){options.evaluateHang();await new Promise(()=>{});}
      if(options.routeOnObservation&&(!calls.observationRouteDispositions?.length||options.routeOnObservation!=='first')){
        let disposition;
        await calls.routeHandler({
          request:()=>({method:()=> 'GET',url:()=>url,headers:()=>({accept:'application/json'}),postDataBuffer:()=>null}),
          continue:async()=>{disposition='CONTINUE';},abort:async()=>{disposition='ABORT';},
        });
        calls.observationRouteDispositions=[...(calls.observationRouteDispositions||[]),disposition];
        if(disposition==='ABORT')throw Object.assign(new Error('synthetic request aborted: '+url),{code:'ROUTE_DENIED'});
      }
    },
    url(){return currentUrl;},
    async waitForLoadState() { calls.events.push('load'); },
    getByPlaceholder(name) {
      return { fill: async value => { calls.selectors.push(['placeholder', name, value]);
        if (options.fillError !== undefined) throw Object.assign(new Error('synthetic fill failure'), { code: options.fillError }); } };
    },
    getByRole(role, query = {}) {
      const locator={
        click: async () => { calls.selectors.push(['role', role, query]);if(role==='link'){
          const path={"Robo Trader":'/robo',Portfolio:'/portfolio',Activity:'/activity'}[query.name];if(path)currentUrl=FRONTEND+path;} },
        isVisible: async () => options.hiddenHeading !== true,
        count: async () => role === 'alert' ? (options.alertCount || 0) : role === 'status' ? (options.statusCount || 0) : 1,
        async waitFor(){if(options.hiddenHeading)throw new Error('hidden');},
        first(){return this;},
      };return locator;
    },
    getByText(value, query) {
      calls.selectors.push(['text', value, query]);
      return syntheticLocator(value,value);
    },
    locator(selector) { calls.selectors.push(['locator', selector]);return syntheticCard('',selector); },
    async waitForResponse(predicate) {
      const ownerId=typeof options.ownerId==='function'?options.ownerId():options.ownerId;
      const ownerUsername=typeof options.ownerUsername==='function'?options.ownerUsername():options.ownerUsername;
      for(const status of options.meStatuses||[200]){
        const owner=status===200?({user:{id:ownerId||'owner-id',username:ownerUsername||'synthetic-owner'}}):({message:'Unauthorized'});
        // Task 17: body() is the exact response bytes the worker digests.
        const response={url:()=>BACKEND+'/api/me',status:()=>status,request:()=>({method:()=> 'GET'}),json:async()=>owner,body:async()=>Buffer.from(JSON.stringify(owner))};
        const accepted=predicate(response);calls.responseCandidates=[...(calls.responseCandidates||[]),{status,accepted}];if(accepted)return response;
      }
      for(const [target,body] of Object.entries(observationBodies)){
        const raw=options.rawBodies?.[target];
        const response={url:()=>BACKEND+target,status:()=>options.responseStatus?.[target]??200,request:()=>({method:()=> 'GET'}),json:async()=>structuredClone(body),
          body:async()=>Buffer.from(typeof raw==='string'?raw:JSON.stringify(body))};
        if(predicate(response))return response;
      }
      throw new Error('synthetic response sequence exhausted');
    },
    async reload() { calls.events.push('reload'); return { ok: () => true }; },
    async close() { calls.popupCloses++; },
  };
  context = {
    async route(pattern, handler) { calls.events.push('route'); calls.routePattern = pattern; calls.routeHandler = handler; },
    async routeWebSocket(pattern, handler) { calls.events.push('routeWebSocket'); calls.wsPattern = pattern; calls.wsHandler = handler; },
    async addInitScript(script) { calls.events.push('addInitScript'); calls.initScripts = [...(calls.initScripts || []), script]; },
    on(name, handler) { calls.events.push('context.on:' + name); contextHandlers[name] = handler; },
    async newPage() {
      calls.events.push('newPage'); calls.pages.push(page);
      if (contextHandlers.page) await contextHandlers.page(page);
      return page;
    },
    async cookies() { const override=typeof options.cookie==='function'?options.cookie():options.cookie;
      const cookie=Object.assign({ name: 'daytrader_session', value: 'private-cookie', domain: 'backend.example.test', path: '/', secure: true, httpOnly: true, sameSite: 'None' },override||{});
      // I-10 M17: a second, otherwise valid daytrader_session cookie.
      return options.duplicateCookie ? [cookie, { ...cookie, value: 'second-private-cookie' }] : [cookie]; },
    async close() { calls.contextCloses++; if(options.contextCloseFailure)throw new Error('synthetic context close failure'); },
  };
  const browser = {
    async newContext(contextOptions) {
      calls.contexts.push(contextOptions);
      if (options.contextFailure) throw new Error('synthetic context failure');
      return context;
    },
    async close() { calls.browserCloses++; if(options.browserCloseFailure)throw new Error('synthetic browser close failure'); },
  };
  const chromium = {
    async launch(options) { calls.launch.push(options); return browser; },
    async launchPersistentContext(...args) { calls.persistent.push(args); throw new Error('persistent context forbidden'); },
  };
  return { chromium, calls, context, page, contextHandlers };
}

async function startHarness(options = {}) {
  const api = controller();
  const testRun=crypto.randomBytes(16).toString('hex');
  const fake = fakePlaywright({ ...(options.fake || {}), subresources: options.cssAsset ? [CSS_ASSET] : [] });
  const audit=topology({...(options.audit||{}),runId:testRun});
  const links = duplex(audit, { strictWrites: options.strictWrites === true });
  // Task 16c (P76): the bootstrap's family inspections the controller requests, each recorded
  // with the worker and controller frames written before it; `familyInspect(point, call)`
  // answers per request (1-based), else the clean result.
  const familyCalls = [];
  const assetProofs = [];
  const launchEvents = [];
  let activationResolve,activationReject;
  const activationReady=new Promise((resolve,reject)=>{activationResolve=resolve;activationReject=reject;});
  const routeFixture = budgetFixture({ phase: options.phase || A, journal: options.journal,
    runId: testRun, configIdentity: '3'.repeat(64), assetPath: '/static/js/main.js', assetBody: Buffer.from('abc'),
    extraAssets: [...(options.indexAsset === false ? [] : [INDEX_ASSET]), ...(options.cssAsset ? [CSS_ASSET] : [])],
    inspectBrowserEvidence: roles.inspectBrowserRequestEvidence });
  const bundle = receipts.createBrowserAssetBundle(routeFixture.release, routeFixture.assets, routeFixture.trust,
    routeFixture.releaseBytes, routeFixture.assetBytes);
  const binding = compositionBinding(testRun);
  const cfg = receipts.createBrowserControllerConfig(routeFixture.release, routeFixture.assets, routeFixture.trust, bundle,
    { runtime: JSON.parse(JSON.stringify(api.RUNTIME_PINS)), paths: { ...PATHS, ...(options.config?.paths || {}) } }, binding);
  const projected = receipts.inspectBrowserControllerConfig(cfg);
  const workerCfg = JSON.parse(JSON.stringify(projected));
  if (options.workerConfig) Object.assign(workerCfg, options.workerConfig);
  // C1 double: the shared cleanup end exists only after the terminal start.
  let cleanupStarted = false;
  const launchContext = Object.freeze({
    channel: Object.freeze({}), expected: Object.freeze({ binding: options.expectedBinding || binding }),
    clock: options.workerClock || Object.freeze({ sample: () => [160, 1000] }),
    cleanupBudget: Object.freeze({
      startTerminal() { cleanupStarted = true; return 120000; },
      remaining() { if (!cleanupStarted) throw Object.assign(new Error('CLEANUP_NOT_STARTED'), { code: 'CLEANUP_NOT_STARTED' }); return 120000; },
    }), prepareRecord: Buffer.from('synthetic-prepare'),
  });
  links.worker.launchContext = launchContext;
  const workerAPI = worker({ chromium: fake.chromium }, { ...receipts, validateAssetResponse(entry, body, contentType) {
    assetProofs.push({ entry, body: Buffer.from(body), contentType });
    return receipts.validateAssetResponse(entry, body, contentType);
  } }, async (channel, expected, clock, cleanupBudget) => {
    assert.equal(channel, launchContext.channel);
    assert.equal(expected, launchContext.expected);
    assert.equal(clock, launchContext.clock);
    assert.equal(cleanupBudget, launchContext.cleanupBudget);
    launchEvents.push('bind');
    const reservation = Object.freeze({});
    return Object.freeze({
      async prepare(record) {
        assert.equal(record, launchContext.prepareRecord);
        launchEvents.push('prepare');
        return reservation;
      },
      async commitFixedBrowserLaunch(value, launchPinnedBrowser) {
        assert.equal(value, reservation);
        assert.equal(typeof launchPinnedBrowser, 'function');
        launchEvents.push('commit');
        const before = fake.calls.launch.length;
        if (options.denyLaunch) { const error=Object.assign(new Error('synthetic guard denial'), { code: 'ACTIVATION_DENIED' });activationReject(error);throw error; }
        const pendingOwner = launchPinnedBrowser();
        assert.equal(fake.calls.launch.length, before + 1, 'Playwright launch must occur synchronously inside the guarded callback');
        let browserOwner;try{browserOwner=await pendingOwner;}catch(error){activationReject(error);throw error;}
        launchEvents.push('started');
        activationResolve();
        return Object.freeze({ status: 'STARTED', browserOwner, applicationPipe: links.worker });
      },
    });
  });
  let activations = 0, stops = 0, waits = 0;
  const grant = Object.freeze({}),handoff=Object.freeze({}),child=Object.freeze({});let waiting=true;
  const authority={
    inspectHandoff:value=>value===handoff?{kind:'BROWSER',runId:testRun,uid:10002,child,privatePipe:links.controller,waiting,confined:true}:null,
    // Task 11 (P5): the authority reports the remaining activation time that bounds activateOnce.
    inspectGrant:value=>value===grant?{kind:'BROWSER',runId:testRun,child,purpose:'CONFINEMENT_PROVED',session:null,remainingMs:60000}:null,
    async activate(){activations++;await activationReady;waiting=false;},
    async stopOwned(owned){assert.equal(owned,child);stops++;return {status:options.stopTimeout?'TIMEOUT':'STOPPED',runId:testRun,child};},
    async waitExit(owned){assert.equal(owned,child);waits++;return {status:'EXITED',runId:testRun,child};},
    async inspectFamily(owned,point){assert.equal(owned,child);
      familyCalls.push(Object.freeze({point,worker:decodedFrames(links.logs,'worker').map(frame=>frame.type),
        controller:decodedFrames(links.logs,'controller').map(frame=>frame.type)}));
      return options.familyInspect?options.familyInspect(point,familyCalls.length):cleanFamily(point);},
  };
  const bootstrap=roles.bindRoleBootstrap(authority,testRun);bootstrap.audit(handoff);
  const rolePort=roles.adoptRole('BROWSER',handoff);
  const admissionPort=budgetAPI.createBrowserAdmissionPort(routeFixture.budget(),routeFixture.policy,routeFixture.browserRequestFromEvidence);
  const workerResult = workerAPI.runBrowserWorker(links.worker, workerCfg);
  workerResult.then(result=>{if(result?.status==='FAILED')activationReject(Object.assign(new Error(result.code),{code:result.code}));}).catch(activationReject);
  if (options.observed) Object.assign(options.observed, {
    fake, links, workerResult, assetProofs, stops: () => stops, waits: () => waits, runId: testRun, familyCalls: () => [...familyCalls],
  });
  const clock = options.controllerClock || Object.freeze({ sample: () => [160, 1000] });
  const session = await api.openBrowser(cfg, { rolePort, grant, admissionPort, clock });
  return { api, fake, links, cfg, session, workerResult, assetProofs, decisions:routeFixture.intents, launchEvents,runId:testRun, routeFixture,
    activations: () => activations, stops: () => stops, waits: () => waits, cleanupStarted: () => cleanupStarted,
    familyCalls: () => [...familyCalls] };
}

// Task 16 (T13 I-8): a real BrowserSession whose worker side the test scripts frame by
// frame. The controller (browser.cjs), the adopted role port and the application pipe
// brand are all real; only the worker's frames are synthetic. `hooks` shape the answers.
const VIEW_ROUTES = Object.freeze({ ROBO: 7, PORTFOLIO: 2, ACTIVITY: 3 });
function scriptedBrowser(options = {}) {
  const api = controller();
  const runId = options.runId || crypto.randomBytes(16).toString('hex');
  const pipeRunId = options.pipeRunId || runId;
  const configIdentity = options.configIdentity || '3'.repeat(64);
  const routeFixture = budgetFixture({ runId, configIdentity, assetPath: '/static/js/main.js', assetBody: Buffer.from('abc'),
    extraAssets: options.extraAssets || [] });
  const bundle = receipts.createBrowserAssetBundle(routeFixture.release, routeFixture.assets, routeFixture.trust,
    routeFixture.releaseBytes, routeFixture.assetBytes);
  const cfg = receipts.createBrowserControllerConfig(routeFixture.release, routeFixture.assets, routeFixture.trust, bundle,
    { runtime: JSON.parse(JSON.stringify(api.RUNTIME_PINS)), paths: { ...PATHS } }, compositionBinding(runId, { configIdentity }));
  const entries = receipts.inspectBrowserControllerConfig(cfg).assetEntries;
  const links = duplex(topology({ runId: pipeRunId }));
  if (options.controllerAudit) links.controller.audit = options.controllerAudit;
  const handoff = Object.freeze({}), child = Object.freeze({}), grant = Object.freeze({});
  let waiting = true, stops = 0, outgoing = 0;
  const familyCalls = [];
  const authority = {
    inspectHandoff: value => value === handoff ? { kind: 'BROWSER', runId: pipeRunId, uid: 10002, child, privatePipe: links.controller, waiting, confined: true } : null,
    inspectGrant: value => value === grant ? { kind: 'BROWSER', runId: pipeRunId, child, purpose: 'CONFINEMENT_PROVED', session: null, remainingMs: 60000 } : null,
    async activate() { waiting = false; },
    async stopOwned(owned) { assert.equal(owned, child); stops++; return { status: 'STOPPED', runId: pipeRunId, child }; },
    async waitExit(owned) { assert.equal(owned, child); return { status: 'EXITED', runId: pipeRunId, child }; },
    // Task 16c (P76): the bootstrap's answer to the controller's BROWSER_FAMILY request.
    async inspectFamily(owned, point) { assert.equal(owned, child);
      familyCalls.push(Object.freeze({ point, controller: decodedFrames(links.logs, 'controller').map(frame => frame.type) }));
      return options.familyInspect ? options.familyInspect(point, familyCalls.length) : cleanFamily(point); },
  };
  roles.bindRoleBootstrap(authority, pipeRunId).audit(handoff);
  const rolePort = roles.adoptRole('BROWSER', handoff);
  const received = [], hooks = options.hooks || {};
  function send(type, payload) {
    const bare = { version: 1, runId: pipeRunId, sequence: ++outgoing, type, payload };
    // Only the legacy-branch test MACs its frames, in the removed acceptance:browser:v1 form.
    const mac = options.legacyMac ? { mac: crypto.createHmac('sha256', Buffer.from(options.legacyMac, 'hex'))
      .update('acceptance:browser:v1\0WORKER_TO_CONTROLLER\0' + canonical(bare)).digest('hex') } : {};
    return links.worker.write(inheritedFrame({ ...bare, ...mac }));
  }
  const fingerprint = (action, payload) => typeof hooks.fingerprint === 'function' ? hooks.fingerprint(action, payload) : options.fingerprint || 'b'.repeat(64);
  // Task 17: the scripted worker echoes each SESSION_READINESS phase and sequence, and each view
  // carries the sequence of its phase's readiness (as the real worker does).
  const readySequences = {};
  async function respond({ actionId, action, payload }) {
    const code = typeof hooks.error === 'function' ? hooks.error(action, payload) : null;
    if (code) return send('ERROR', { actionId, code });
    if (action === 'LOGIN_SESSION') {
      await send('FILLED', { actionId, status: 'FILLED' });
      if (typeof hooks.beforeBound === 'function') await hooks.beforeBound();
      return send('RESULT', { actionId, status: 'SESSION_BOUND', fingerprint: fingerprint(action, payload) });
    }
    if (action === 'SESSION_OBSERVATION') return send('RESULT', { actionId, status: 'SESSION_OBSERVED', fingerprint: fingerprint(action, payload) });
    if (action === 'SESSION_READINESS') {
      readySequences[payload.phase] = payload.sequence;
      return send('RESULT', { actionId, status: 'READINESS_OBSERVED', runId: pipeRunId, phase: payload.phase, sequence: payload.sequence,
        sessionFingerprint: fingerprint(action, payload), readinessDigest: 'd'.repeat(64),
        ownerDigest: typeof hooks.ownerDigest === 'function' ? hooks.ownerDigest(payload) : 'e'.repeat(64), checkedAtMonotonicMs: 1000,
        ...(typeof hooks.readiness === 'function' ? hooks.readiness(payload) : {}) });
    }
    if (typeof hooks.onView === 'function') hooks.onView(payload.view);
    return send('RESULT', { actionId, status: 'VIEW_OBSERVED', view: payload.view, phase: payload.phase, sequence: readySequences[payload.phase] ?? 1,
      schemaValidation: true, renderedData: true, validEmptyState: false, noError: true, source: 'alpaca-paper', brokerError: false,
      routeCount: VIEW_ROUTES[payload.view], renderedCount: 1, fingerprint: fingerprint(action, payload),
      ...(typeof hooks.view === 'function' ? hooks.view(payload.view) : {}) });
  }
  const valid = entries.map(entry => ({ entryId: 'frontend-asset:' + entry.path, hash: entry.hash, sizeMatch: true, hashMatch: true, mimeMatch: true }));
  const proofs = typeof options.proofs === 'function' ? options.proofs(valid) : valid;
  (async () => {
    await send('ASSETS', { proofs });
    // Task 16c: extra worker frames before READY (a worker-authored FAMILY frame is never evidence).
    for (const [type, payload] of options.beforeReady || []) await send(type, payload);
    await send('READY', { status: 'READY' });
    while (true) {
      const frame = JSON.parse((await links.worker.read()).subarray(4).toString('ascii')); received.push(frame);
      if (frame.type === 'CLOSE') { await send('EXIT', { status: 'EXITED', runId: pipeRunId }); return; }
      if (frame.type === 'ACTION') await respond(frame.payload);
    }
  })().catch(() => {});
  const opened = api.openBrowser(cfg, { rolePort, grant, admissionPort: Object.freeze({}), clock: Object.freeze({ sample: () => [160, 1000] }) });
  opened.catch(() => {});
  return { api, cfg, links, runId, opened, stops: () => stops, routeFixture, familyCalls: () => [...familyCalls],
    send: (type, payload) => send(type, payload),
    actions: () => received.filter(frame => frame.type === 'ACTION').map(frame => frame.payload),
    written: () => Buffer.concat(links.logs.filter(row => row.from === 'controller').map(row => row.bytes)).toString('ascii') };
}
async function scriptedSession(options = {}) {
  const scripted = scriptedBrowser(options);
  scripted.session = await scripted.opened;
  return scripted;
}

// Task 16 (T13 I-6, m-1): a fake /proc in the Linux 6.8 formats, for the worker's native readers.
//  - fs/proc/array.c:189-196 (four Uid and four Gid fields, tab separated), :335-341 (NoNewPrivs,
//    Seccomp, Seccomp_filters); include/uapi/linux/seccomp.h:12 SECCOMP_MODE_FILTER 2.
//  - net/socket.c:362 `socket:[%lu]` and fs/pipe.c:881 `pipe:[%lu]` descriptor links.
//  - net/unix/af_unix.c:3282-3289 (header; inode is the 7th field), net/ipv4/tcp_ipv4.c:2896 and
//    :2945-2947, net/ipv6/tcp_ipv6.c:2211 and :2270-2275, net/ipv4/udp.c:3082 and :3098-3100,
//    net/ipv6/datagram.c:1055 with include/net/transp_v6.h:59-64 (inode is the 10th field).
//    Request and TIME_WAIT rows (tcp_ipv4.c:2835, :2929) carry inode 0.
const NET_TABLES = Object.freeze({
  unix: 'Num       RefCount Protocol Flags    Type St Inode Path\n' +
    '0000000000000000: 00000002 00000000 00000000 0001 03 41001\n' +
    '0000000000000000: 00000003 00000000 00010000 0001 01 41002 @chromium-sandbox-ipc\n',
  tcp: '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode' + ' '.repeat(12) + '\n' +
    '   0: 0100007F:E0A2 0100007F:0C38 01 00000000:00000000 00:00000000 00000000 10002        0 41003 1 0000000000000000 20 4 30 10 -1\n' +
    '   1: 0100007F:E0A4 0100007F:0C38 06 00000000:00000000 03:00000F9F 00000000     0        0 0 3 0000000000000000\n',
  tcp6: '  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n' +
    '   0: 00000000000000000000000001000000:E0A6 00000000000000000000000001000000:0C38 01 00000000:00000000 00:00000000 00000000 10002        0 41004 1 0000000000000000 20 4 30 10 -1\n',
  udp: '   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops' + ' '.repeat(12) + '\n' +
    '  101: 0100007F:D431 00000000:0000 07 00000000:00000000 00:00000000 00000000 10002        0 41005 2 0000000000000000 0\n',
  udp6: '  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n',
});
const SOCKET_INODES = Object.freeze({ 41001: 'UNIX', 41002: 'UNIX', 41003: 'TCP', 41004: 'TCP', 41005: 'UDP' });
function procError(code, target) { return Object.assign(new Error(code + ' ' + target), { code }); }
function statusText(overrides = {}) {
  const rows = { Uid: '10002\t10002\t10002\t10002', Gid: '10002\t10002\t10002\t10002', CapEff: '0000000000000000',
    NoNewPrivs: '1', Seccomp: '2', Seccomp_filters: '1', ...overrides };
  return ['Name:\tchrome', 'Umask:\t0022', 'State:\tS (sleeping)', 'Tgid:\t202', 'Pid:\t202', 'PPid:\t101', 'TracerPid:\t0',
    ...['Uid', 'Gid'].filter(name => rows[name] !== null).map(name => name + ':\t' + rows[name]),
    'FDSize:\t64', 'Groups:\t', 'CapInh:\t0000000000000000', 'CapPrm:\t0000000000000000',
    ...['CapEff', 'NoNewPrivs', 'Seccomp', 'Seccomp_filters'].filter(name => rows[name] !== null).map(name => name + ':\t' + rows[name]),
    'Speculation_Store_Bypass:\tthread vulnerable', ''].join('\n');
}
// Task 16c (P79): the worker reads only its own /proc/self view (and /proc/net, its own netns).
// The family walk (children files, other processes' fd tables) moved to the bootstrap.
function fakeProc(processes = selfProcesses(), net = {}) {
  const tables = { ...NET_TABLES, ...net }, open = new Set();
  const processFor = (pid, target) => { const value = processes[pid]; if (!value) throw procError('ENOENT', target); return value; };
  return {
    readFileSync(target) {
      let match;
      if ((match = /^\/proc\/net\/(unix|tcp6?|udp6?)$/.exec(target))) { const value = tables[match[1]]; if (value instanceof Error) throw value; return value; }
      if (target === '/proc/self/status') { const status = processFor('self', target).status; if (status instanceof Error) throw status; return status; }
      if (processes.self && target === '/proc/net/dev') return processes.self.netDev;
      if (processes.self && target === '/proc/self/mountinfo') return processes.self.mountinfo;
      throw procError('ENOENT', target);
    },
    opendirSync(target) {
      if (target !== '/proc/self/fd') throw procError('ENOENT', target);
      const fds = processFor('self', target).fds; if (fds instanceof Error) throw fds;
      const names = Object.keys(fds); let index = 0; open.add('self');
      return { readSync() { return index < names.length ? { name: names[index++] } : null; }, closeSync() { open.delete('self'); } };
    },
    readlinkSync(target) {
      const match = /^\/proc\/self\/fd\/([0-9]+)$/.exec(target); if (!match) throw procError('ENOENT', target);
      const link = processFor('self', target).fds[match[1]];
      if (typeof link === 'function') return link(open.has('self'));
      if (link === undefined) throw procError('ENOENT', target);
      if (link instanceof Error) throw link;
      return link;
    },
  };
}
function nativeReaders() {
  const api = worker(fakePlaywright(), receipts, async () => assert.fail('binding must not start'), { process });
  for (const name of ['classifyDescriptor', 'socketInodeFamilies', 'procStatus', 'forbiddenDescriptorCounts', 'nativeTopology'])
    assert.equal(typeof api[name], 'function', name + ' native reader is absent');
  return api;
}
function plainCopy(value) { return JSON.parse(JSON.stringify(value)); }
// The worker's own /proc/self view for nativeTopology.
function selfProcesses(overrides = {}) {
  return { self: { status: statusText(), netDev: 'Inter-|   Receive\n face |bytes\n    lo: 0 0\n',
    mountinfo: '36 25 0:32 / / rw,nosuid - tmpfs tmpfs rw\n',
    fds: { 0: '/dev/null', 1: '/dev/null', 2: '/dev/null', 3: 'pipe:[11]', 4: 'pipe:[12]', 5: 'anon_inode:[eventpoll]',
      9: open => { if (!open) throw procError('ENOENT', 'closed listing descriptor'); return '/proc/101/fd'; } }, ...overrides } };
}
// The real init frame carries the composition channel key; the worker topology must not copy it (P28).
const SELF_INIT = Object.freeze({ binding: Object.freeze({ runId: RUN }), channelKeyHex: KEY });

async function closeHarness(h) {
  const result = await h.session.close();
  const workerExit = await h.workerResult;
  return { result, workerExit };
}

async function settled(condition, turns = 200) {
  for (let turn = 0; turn < turns && !condition(); turn++) await new Promise(resolve => setImmediate(resolve));
  return condition();
}
function within(promise, milliseconds) {
  let timer;
  return Promise.race([promise.then(() => 'RESOLVED', error => 'REJECTED:' + error.code),
    new Promise(resolve => { timer = setTimeout(() => resolve('BLOCKED'), milliseconds); })]).finally(() => clearTimeout(timer));
}
function steppedClock(start = [160, 1000]) {
  let now = [...start];
  return { clock: Object.freeze({ sample: () => [...now] }), set(value) { now = [...value]; } };
}
const login = () => ({ ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password' });

test('no_bootstrap_proof_no_launch', async () => {
  const api = controller();
  let activated = 0;
  await assert.rejects(api.openBrowser(trustedConfig(api), {
    rolePort: { async activateOnce() { activated++; } }, grant: null,
    admissionPort: Object.freeze({}),
  }), { code: 'BOOTSTRAP_REQUIRED' });
  assert.equal(activated, 0);
});

test('inherited_entry_uses_only_fd3_fd4_and_malformed_init_never_launches', async () => {
  const fake = fakePlaywright(), workerAPI = worker({ chromium: fake.chromium }, receipts, async () => assert.fail('binding must not start'));
  const body = Buffer.from('{}', 'ascii'), prefix = Buffer.alloc(4); prefix.writeUInt32BE(body.length);
  const input = Buffer.concat([prefix, body]); const output = []; const closed = [];
  const fsBinding = {
    promises:{stat:async()=>({})},
    writeSync(fd, bytes, start, length) { assert.equal(fd, 4); output.push(Buffer.from(bytes.subarray(start, start + length))); return length; },
    closeSync(fd) { closed.push(fd); },
  };
  const reader={read:async()=>input,drain:()=>[],close(){}};
  assert.equal(await workerAPI.inheritedMain(['--inherited'], { fs: fsBinding,reader,platform: 'linux', arch: 'arm64', uid: 10002 }), 1);
  assert.equal(Buffer.concat(output).toString('ascii'), 'WAITING\n');
  assert.deepEqual(closed, [3, 4]);
  assert.equal(fake.calls.launch.length, 0);
  assert.equal(await workerAPI.inheritedMain([], { fs: fsBinding, platform: 'linux', arch: 'arm64', uid: 10002 }), 64);
});

test('x20_worker_warms_four_concurrent_pool_stats_before_waiting', { timeout: 5000 }, async () => {
  const fake = fakePlaywright(), workerAPI = worker({ chromium: fake.chromium }, receipts, async () => assert.fail('binding must not start'));
  const trace = [], held = [];
  const fsBinding = {
    promises: { stat(target) { assert.equal(target, '/proc/self'); trace.push('stat'); return new Promise(resolve => held.push(resolve)); } },
    writeSync(fd, bytes, start, length) { assert.equal(fd, 4); trace.push('write:' + Buffer.from(bytes.subarray(start, start + length)).toString('ascii').trim()); return length; },
    closeSync() {},
  };
  const reader = { read: async () => { trace.push('read'); return Buffer.alloc(0); }, drain: () => [], close() {} };
  const exit = workerAPI.inheritedMain(['--inherited'], { fs: fsBinding, reader, platform: 'linux', arch: 'arm64', uid: 10002 });
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(trace, ['stat', 'stat', 'stat', 'stat'], 'four concurrent stats, and neither WAITING nor a read, before any resolves');
  while (held.length) held.shift()({});
  assert.equal(await exit, 1);
  assert.deepEqual(trace.slice(0, 6), ['stat', 'stat', 'stat', 'stat', 'write:WAITING', 'read']);
  const failing = []; 
  assert.equal(await workerAPI.inheritedMain(['--inherited'], { fs: { promises: { stat: async () => { throw new Error('EIO'); } }, writeSync(fd) { failing.push(fd); return 1; }, closeSync() {} }, reader, platform: 'linux', arch: 'arm64', uid: 10002 }), 1);
  assert.deepEqual(failing, [], 'a failed warm-up writes no WAITING');
});

test('worker_inherited_reader_rejects_a_truncated_frame_at_eof', { timeout: 5000 }, async () => {
  const { Readable } = require('node:stream');
  const fake = fakePlaywright(), workerAPI = worker({ chromium: fake.chromium }, receipts, async () => assert.fail('binding must not start'));
  const frameOf = text => { const body = Buffer.from(text, 'ascii'), prefix = Buffer.alloc(4); prefix.writeUInt32BE(body.length); return Buffer.concat([prefix, body]); };
  const open = chunks => workerAPI.inheritedReader({ createReadStream: () => Readable.from(chunks) });
  const whole = frameOf('{"a":1}'), prefix = Buffer.alloc(4); prefix.writeUInt32BE(40);
  let reader = open([whole.subarray(0, 3), whole.subarray(3)]);
  assert.deepEqual(await reader.read(), whole);
  await assert.rejects(reader.read(), { code: 'CHANNEL_EOF' });
  for (const tail of [Buffer.from([0, 0, 0]), Buffer.concat([prefix, Buffer.from('{"a"')])]) {
    reader = open([whole, tail]);
    assert.deepEqual(await reader.read(), whole);
    await assert.rejects(reader.read(), { code: 'FRAME_DENIED' });
  }
});

test('valid_inherited_protocol_transports_config_but_denies_at_unavailable_native_fence', async () => {
  const api=controller(),fake=fakePlaywright(),runId=crypto.randomBytes(16).toString('hex'),key='6'.repeat(64);
  const binding=compositionBinding(runId),identity={childId:'7'.repeat(32),pipeId:'8'.repeat(32)};
  const routeFixture=budgetFixture({runId,configIdentity:binding.configIdentity,assetPath:'/static/js/main.js',assetBody:Buffer.from('abc')});
  const bundle=receipts.createBrowserAssetBundle(routeFixture.release,routeFixture.assets,routeFixture.trust,routeFixture.releaseBytes,routeFixture.assetBytes);
  const configValue=receipts.inspectBrowserControllerConfig(receipts.createBrowserControllerConfig(routeFixture.release,routeFixture.assets,routeFixture.trust,bundle,
    {runtime:JSON.parse(JSON.stringify(api.RUNTIME_PINS)),paths:{...PATHS}},binding));
  const init=inheritedFrame({version:1,kind:'BROWSER_WORKER_INIT',binding,role:'BROWSER',...identity,channelKeyHex:key});
  const proof={proofDigest:'9'.repeat(64),generation:1,expiresAtMs:190,monotonicDeadlineMs:9000},grantId='a'.repeat(32),commitId='b'.repeat(32);
  const prepare=browserBootstrapFrame(binding,key,1,'PREPARE',{grantId,...proof,browserConfig:configValue},identity);
  const queued=[init,prepare],waiters=[],outputFrames=[],closed=[];
  const deliver=bytes=>{const waiter=waiters.shift();if(waiter)waiter(bytes);else queued.push(bytes);};
  const reader={read:async()=>queued.length?queued.shift():new Promise(resolve=>waiters.push(resolve)),drain:()=>queued.splice(0),close(){}};
  const fsBinding={
    promises:{stat:async()=>({})},
    writeSync(fd,bytes,start,length){assert.equal(fd,4);const value=Buffer.from(bytes.subarray(start,start+length));
      if(value.toString('ascii')!=='WAITING\n'){const frame=JSON.parse(value.subarray(4).toString('ascii'));outputFrames.push(frame);
        if(frame.action==='PREPARED')setImmediate(()=>deliver(browserBootstrapFrame(binding,key,2,'COMMIT',{grantId,reservationId:frame.payload.reservationId,commitId,generation:1},identity)));
        if(frame.action==='REFRESH')setImmediate(()=>deliver(browserBootstrapFrame(binding,key,3,'CURRENT',{requestSequence:frame.sequence,grantId,reservationId:frame.payload.reservationId,commitId,generation:1,...proof,
          eventCheckpoint:{binding,generation:1,sequence:1,sourceIdentity:'c'.repeat(32),lostCount:0}},identity)));
      }return length;},
    closeSync(fd){closed.push(fd);},
    readlinkSync(path){const fd=path.split('/').pop();return fd==='3'?'pipe:[3]':fd==='4'?'pipe:[4]':'/dev/null';},
    opendirSync(){const names=['0','1','2','3','4'];return {readSync:()=>names.length?{name:names.shift()}:null,closeSync(){}};},
    readFileSync(path){if(path==='/proc/self/status')return statusText();
      if(/^\/proc\/net\/(unix|tcp6?|udp6?)$/.test(path))return NET_TABLES[path.slice(10)];
      if(path==='/proc/net/dev')return 'Inter-| Receive | Transmit\n face |bytes\n lo: 0\n';
      if(path==='/proc/self/mountinfo')return '36 25 0:32 / / rw,nosuid - tmpfs tmpfs rw\n';throw new Error('unexpected read '+path);},
  };
  let bindCalls=0,bindError;
  const workerAPI=worker({chromium:fake.chromium},receipts,async(...args)=>{bindCalls++;try{return await roles.bindBrowserWorkerChannel(...args);}catch(error){bindError=error;throw error;}});
  assert.equal(await workerAPI.inheritedMain(['--inherited'],{fs:fsBinding,reader,clock:{sample:()=>[160,1000]},platform:'linux',arch:'arm64',uid:10002}),1);
  assert.equal(fake.calls.launch.length,0);
  assert.equal(bindCalls,1,bindError?.code);
  assert.equal(bindError,undefined,bindError?.code);
  assert.equal(outputFrames.some(frame=>frame.action==='STARTED'),false);
  assert.equal(outputFrames.some(frame=>frame.action==='FAILED'),true,JSON.stringify(outputFrames));
  assert.deepEqual(closed,[3,4]);
});

test('worker_local_guard_commits_the_only_playwright_launch', async () => {
  const h = await startHarness();
  assert.deepEqual(h.launchEvents, ['bind', 'prepare', 'commit', 'started']);
  assert.equal(h.fake.calls.launch.length, 1);
  await closeHarness(h);
});

test('initial_navigation_is_login_and_continued_in_phase_P', async () => {
  // T13 I-1: the first navigation is FRONTEND/login, decided by admission before assets and READY.
  const first = {};
  const h = await startHarness({ phase: 'PREFLIGHT', fake: { initialRoute: true }, observed: first }).catch(error => error);
  const target = new URL(first.fake.calls.goto.url);
  assert.equal(target.origin, FRONTEND);
  assert.equal(target.pathname, '/login');
  assert.equal(target.search + target.hash, '');
  assert.equal(first.fake.calls.goto.options.waitUntil, 'domcontentloaded');
  assert.equal(first.fake.calls.initialRouteDisposition, 'CONTINUE');
  assert.equal(h instanceof Error, false, h?.code);
  const frames = decodedFrames(h.links.logs, 'worker');
  assert.deepEqual(frames.slice(0, 3).map(frame => frame.type), ['ROUTE', 'ASSETS', 'READY']);
  assert.equal(frames[0].payload.url, FRONTEND + '/login');
  assert.equal(frames[0].payload.method, 'GET');
  const decision = decodedFrames(h.links.logs, 'controller')[0];
  assert.equal(decision.type, 'DECISION');
  assert.deepEqual(decision.payload, { requestId: frames[0].payload.requestId, decision: 'CONTINUE' });
  assert.deepEqual(h.decisions.map(row => [row.routeId, row.phase, row.outcome]), [['frontend-document', 'PREFLIGHT', 'RESERVED']]);
  assert.equal(h.session.failureCode(), null);
  await closeHarness(h);
  // The fake goto rejects an aborted navigation: /login is not admissible in phase A, so READY is never reached.
  const observed = {};
  await assert.rejects(startHarness({ fake: { initialRoute: true }, observed }), { code: 'ROUTE_DENIED' });
  assert.equal(observed.fake.calls.initialRouteDisposition, 'ABORT');
  assert.equal(decodedFrames(observed.links.logs, 'worker').some(frame => ['ASSETS', 'READY'].includes(frame.type)), false);
  assert.equal(observed.stops(), 1);
});

test('worker_local_guard_denial_never_launches', async () => {
  const observed = {};
  await assert.rejects(startHarness({ denyLaunch: true, observed }), { code: 'ACTIVATION_DENIED' });
  assert.equal(observed.fake.calls.launch.length, 0);
  assert.equal(observed.stops(), 1);
});

test('sandbox_enabled_no_no_sandbox', async () => {
  const h = await startHarness();
  assert.equal(h.activations(), 1);
  assert.equal(h.fake.calls.launch.length, 1);
  const launch = h.fake.calls.launch[0];
  assert.equal(launch.chromiumSandbox, true);
  assert.equal(launch.executablePath, h.api.RUNTIME_PINS.chromium.executablePath);
  assert.equal(launch.args.includes('--no-sandbox'), false);
  await closeHarness(h);
});

test('one_nonpersistent_context', async () => {
  const h = await startHarness();
  assert.equal(h.fake.calls.persistent.length, 0);
  assert.equal(h.fake.calls.contexts.length, 1);
  assert.equal(h.fake.calls.pages.length, 1);
  assert.equal(Object.hasOwn(h.fake.calls.contexts[0], 'storageState'), false);
  await closeHarness(h);
});

test('SW_registration_and_fetch_blocked_extensions_downloads_capture_disabled', async () => {
  const h = await startHarness();
  const launch = h.fake.calls.launch[0], context = h.fake.calls.contexts[0];
  assert.equal(context.serviceWorkers, 'block');
  assert.equal(context.acceptDownloads, false);
  for (const key of ['recordHar', 'recordVideo']) assert.equal(Object.hasOwn(context, key), false);
  assert.ok(launch.args.includes('--disable-extensions'));
  assert.equal(h.fake.calls.assetBodies, 1);
  assert.equal(h.fake.calls.documentBodies, 1);
  assert.deepEqual(h.assetProofs.map(row => row.entry.path).sort(), ['/index.html', '/static/js/main.js']);
  assert.deepEqual([...h.assetProofs.find(row => row.entry.path === '/static/js/main.js').body], [...Buffer.from('abc')]);
  assert.deepEqual([...h.assetProofs.find(row => row.entry.path === '/index.html').body], [...INDEX_BODY]);
  assert.equal(h.fake.calls.routeFetches, 0);
  const workerFrames = decodedFrames(h.links.logs, 'worker');
  assert.deepEqual(workerFrames.slice(0, 2).map(frame => frame.type), ['ASSETS', 'READY']);
  assert.deepEqual(workerFrames[0].payload.proofs, [{
    entryId: 'frontend-asset:/static/js/main.js', hash: crypto.createHash('sha256').update('abc').digest('hex'),
    sizeMatch: true, hashMatch: true, mimeMatch: true,
  }, {
    entryId: 'frontend-asset:/index.html', hash: crypto.createHash('sha256').update(INDEX_BODY).digest('hex'),
    sizeMatch: true, hashMatch: true, mimeMatch: true,
  }]);
  await closeHarness(h);
});

test('all_required_asset_proofs_precede_ready', async () => {
  const observed = {};
  const assets = [
    { path: '/static/js/main.js', hash: 'a'.repeat(64), size: 3, mime: 'application/javascript' },
    { path: '/static/js/missing.js', hash: 'b'.repeat(64), size: 3, mime: 'application/javascript' },
  ];
  await assert.rejects(startHarness({ workerConfig: { assetEntries: assets }, observed }), { code: 'ACTIVATION_DENIED' });
  assert.equal(observed.fake.calls.contextCloses, 0);
  assert.equal(observed.fake.calls.browserCloses, 0);
  assert.equal(observed.stops(), 1);
});

test('asset_proof_requires_the_exact_frontend_origin', async () => {
  const observed = {};
  await assert.rejects(startHarness({ fake: { assetOrigin: BACKEND }, observed }), { code: 'OBSERVATION_FAILED' });
  assert.equal(observed.fake.calls.contextCloses, 1);
  assert.equal(observed.fake.calls.browserCloses, 1);
  assert.equal(observed.stops(), 1);
});

test('partial_launch_failure_closes_browser_and_original_role', async () => {
  const observed = {};
  await assert.rejects(startHarness({ fake: { contextFailure: true }, observed }), { code: 'ACTIVATION_DENIED' });
  assert.equal(observed.fake.calls.browserCloses, 1);
  assert.equal(observed.stops(), 1);
});

test('browser_owner_retains_both_cleanup_obligations_when_one_close_fails',async()=>{
  const h=await startHarness({fake:{contextCloseFailure:true}});
  await assert.rejects(h.session.close(),Error);
  await h.workerResult;
  assert.equal(h.fake.calls.contextCloses,1);
  assert.equal(h.fake.calls.browserCloses,1);
  assert.equal(h.stops(),1);
});
test('browser_exit_never_hides_original_role_cleanup_timeout',async()=>{
  const h=await startHarness({stopTimeout:true});
  const outcomes=await Promise.allSettled([h.session.close(),h.session.close()]);
  assert.deepEqual(outcomes.map(value=>[value.status,value.reason?.code]),[
    ['rejected','CLEANUP_UNCERTAIN'],['rejected','CLEANUP_UNCERTAIN'],
  ]);
  assert.equal((await h.workerResult).status,'EXITED');assert.equal(h.stops(),1);
});

test('popup_new_page_and_WebSocket_WebTransport_rejected_before_forward', async () => {
  const h = await startHarness();
  const events = h.fake.calls.events;
  assert.ok(events.indexOf('routeWebSocket') < events.indexOf('newPage'));
  assert.ok(events.indexOf('addInitScript') < events.indexOf('newPage'));
  const popup = { close: async () => { h.fake.calls.popupCloses++; } };
  await h.fake.contextHandlers.page(popup);
  let aborts = 0;
  await h.fake.calls.routeHandler({
    request: () => ({
      method: () => 'GET', url: () => FRONTEND + '/popup', headers: () => ({}), postDataBuffer: () => null,
      frame: () => ({ page: () => popup }),
    }),
    continue: async () => assert.fail('popup request forwarded'),
    abort: async () => { aborts++; },
  });
  await h.fake.calls.wsHandler({ close: async () => { h.fake.calls.websocketCloses++; } });
  assert.equal(h.fake.calls.popupCloses, 1);
  assert.equal(aborts, 1);
  assert.equal(h.decisions.length, 0);
  assert.equal(h.fake.calls.websocketCloses, 1);
  assert.match(h.fake.calls.initScripts.map(String).join('\n'), /WebTransport/);
  await closeHarness(h);
});

test('QUIC_WebRTC_nonproxy_disabled', async () => {
  const h = await startHarness();
  const args = h.fake.calls.launch[0].args;
  assert.ok(args.includes('--disable-quic'));
  assert.ok(args.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp'));
  assert.ok(args.some(value => value.includes('WebRtcHideLocalIpsWithMdns')));
  await closeHarness(h);
});

test('ignoreHTTPSErrors_false_no_customCA', async () => {
  const h = await startHarness();
  const launch = h.fake.calls.launch[0], context = h.fake.calls.contexts[0];
  assert.equal(context.ignoreHTTPSErrors, false);
  assert.equal(Object.hasOwn(context, 'clientCertificates'), false);
  assert.equal(Object.hasOwn(launch.env, 'NODE_EXTRA_CA_CERTS'), false);
  assert.equal(Object.hasOwn(launch.env, 'SSL_CERT_FILE'), false);
  await closeHarness(h);
});

test('guest_proxy_no_DIRECT', async () => {
  const h = await startHarness();
  const launch = h.fake.calls.launch[0];
  assert.deepEqual(JSON.parse(JSON.stringify(launch.proxy)), { server: 'http://127.0.0.1:3128', bypass: '' });
  assert.ok(launch.args.includes('--proxy-bypass-list=<-loopback>'));
  assert.equal(launch.args.some(arg => /direct|no-proxy-server/i.test(arg)), false);
  await closeHarness(h);
});

test('profile_support_shm_tmpfs', async () => {
  const h = await startHarness();
  const launch = h.fake.calls.launch[0];
  assert.equal(launch.env.HOME, PATHS.support);
  assert.equal(launch.env.TMPDIR, PATHS.profile);
  assert.equal(launch.env.XDG_CACHE_HOME, PATHS.cache);
  assert.deepEqual([...launch.ignoreDefaultArgs], ['--disable-dev-shm-usage']);
  assert.equal(launch.args.some(arg => arg.startsWith('--user-data-dir')), false);
  await closeHarness(h);
  await assert.rejects(startHarness({ audit: topology({ tmpfsPaths: Object.freeze(['/dev/shm']) }) }), { code: 'ACTIVATION_DENIED' });
});

test('inherited_filter_all_children', async () => {
  const h = await startHarness();
  assert.equal(h.fake.calls.launch.length, 1);
  await closeHarness(h);
  // Task 16c (P79): the worker's own startup self-check; a Chromium child's filter is the bootstrap's
  // check (confinement_test test_browser_family_status_rules). A worker without its inherited filter
  // (mode 0, no filters) never launches.
  const observed={};const bad = startHarness({ observed, audit: { seccomp: 0, seccompFilters: 0 } });
  await assert.rejects(bad, { code: 'ACTIVATION_DENIED' });
  assert.deepEqual({ ...(await observed.workerResult) }, { status: 'FAILED', code: 'ROLE_INVALID' });
  assert.equal(observed.fake.calls.launch.length, 0);
});

test('browser_pid_uid_proc_console_inventory', async () => {
  const h = await startHarness();
  await closeHarness(h);
  // Task 16c (P79): the worker's own startup self-check, one altered fact at a time. The family's
  // members (and the browser pid) are the bootstrap's check (confinement_test BrowserFamilyInspectionTests).
  for (const altered of [
    { procScope: 'HOST' }, { uids: Object.freeze([0, 0, 0, 0]) }, { uids: Object.freeze([10002, 0, 10002, 10002]) },
    { gids: Object.freeze([10002, 10002, 10002, 0]) }, { consoleFds: 1 }, { unknownSocketFds: 1 }, { unexpectedFds: 1 },
    { unreadableFds: 1 }, { capabilities: 'PRESENT' },
  ]) {
    const observed = {};
    await assert.rejects(startHarness({ observed, audit: altered }), { code: 'ACTIVATION_DENIED' }, JSON.stringify(altered));
    assert.deepEqual({ ...(await observed.workerResult) }, { status: 'FAILED', code: 'ROLE_INVALID' }, JSON.stringify(altered));
  }
});

test('runtime_inventory_package_and_lock_are_exact_and_hold_distribution', () => {
  assert.equal(fs.existsSync(PACKAGE), true, 'Task 13 package metadata is absent');
  assert.equal(fs.existsSync(LOCK), true, 'Task 13 lock metadata is absent');
  const pkg = JSON.parse(fs.readFileSync(PACKAGE));
  const lock = JSON.parse(fs.readFileSync(LOCK));
  assert.deepEqual(pkg.dependencies, { playwright: '1.58.2' });
  assert.equal(pkg.engines.node, '24.21.0');
  assert.equal(pkg.acceptanceRuntime.node.archiveSha256, '6ad1325edbdb5649c379b75a237147a666c95d4f9ae8d340fef2d1575d289ad2');
  assert.equal(pkg.acceptanceRuntime.node.executableSha256, '0f8949d1028f6d61506b2d5bc57e7e6fe893d7b1997509b7847294fc9c616584');
  assert.equal(pkg.acceptanceRuntime.playwright.packageSha256, '6dd31a6dc9705b7536c07827db143ebc6ec28c6a65b99a1e0baac5bc8a28c0eb');
  assert.equal(pkg.acceptanceRuntime.playwright.coreSha256, '50e358de81526d5b20ce75a89c96bdc50ae653f077bbc834ada26d92046ce713');
  assert.equal(pkg.acceptanceRuntime.chromium.revision, '1208');
  assert.equal(pkg.acceptanceRuntime.chromium.archiveSha256, '70b4620521b1ada360475e1059dfe9d549a6461a79b9342f85b7d47e44123077');
  assert.equal(pkg.acceptanceRuntime.chromium.executableSha256, '53f5a63ee5d5328f69599a179f174061d50f5b42d41a3a8dec42f379c8193792');
  assert.equal(pkg.acceptanceRuntime.chromium.publisherChecksum, 'OBSERVED_ONLY');
  assert.equal(pkg.acceptanceRuntime.chromium.licenseNotice, 'ABSENT_IN_ARCHIVE');
  assert.equal(pkg.acceptanceRuntime.chromium.distributionStatus, 'HOLD_PENDING_RUNTIME_QUALIFICATION');
  assert.equal(lock.packages['node_modules/playwright'].integrity, 'sha512-vA30H8Nvkq/cPBnNw4Q8TWz1EJyqgpuinBcHET0YVJVFldr8JDNiU9LaWAE1KqSkRYazuaBhTpB5ZzShOezQ6A==');
  assert.equal(lock.packages['node_modules/playwright-core'].integrity, 'sha512-yZkEtftgwS8CsfYo7nm0KE8jsvm6i/PTgVtB8DL726wNf6H2IMsDuxCpJj59KDaxCtSnrWan2AeDqM7JBaultg==');
  assert.equal(Object.keys(lock.packages).some(key => key.includes('@playwright/test') || key.includes('fsevents')), false);
});

test('untrusted_config_paths_origins_and_assets_are_denied_before_activation', async () => {
  const api = controller();
  for (const mutate of [
    value => { value.paths.profile = '/tmp/profile'; },
    value => { value.runBinding.origins.FRONTEND = 'http://frontend.example.test'; },
    value => { value.runBinding.origins.BACKEND = 'https://backend.example.test/path'; },
    value => { value.assetEntries[0].path = '/../secret'; },
    value => { value.assetEntries.push({ ...value.assetEntries[0] }); },
  ]) {
    const value = config(api); mutate(value); let activated = 0;
    await assert.rejects(api.openBrowser(value, {
      rolePort: { async activateOnce() { activated++; } }, grant: Object.freeze({}),
      decideRoute: async () => ({ decision: 'ABORT' }),
    }), { code: 'CONFIG_INVALID' });
    assert.equal(activated, 0);
  }
});

test('worker_independently_rejects_untrusted_config_before_launch', async () => {
  const observed = {};
  await assert.rejects(startHarness({ workerConfig: { paths: { ...PATHS, profile: '/tmp/profile' } }, observed }), { code: 'ACTIVATION_DENIED' });
  assert.equal(observed.fake.calls.launch.length, 0);
  assert.equal(observed.stops(), 1);
  const mismatched = {};
  await assert.rejects(startHarness({ expectedBinding: compositionBinding('0'.repeat(32)), observed: mismatched }), { code: 'ACTIVATION_DENIED' });
  assert.equal(mismatched.fake.calls.launch.length, 0);
});

test('fixed_actions_only_and_private_results', async () => {
  const h = await startHarness();
  await assert.rejects(h.session.perform('EVALUATE', { expression: '1+1' }), { code: 'ACTION_DENIED' });
  await assert.rejects(h.session.perform('OBSERVE_VIEW', { view: '/arbitrary-url' }), { code: 'ACTION_DENIED' });
  await assert.rejects(h.session.perform('LOGIN_FIELDS', { username: 'owner', password: 'secret', extra: true }), { code: 'ACTION_DENIED' });
  await assert.rejects(h.session.perform('LOGIN_SESSION', { ownerId:'owner-id',username: 'x'.repeat(513), password: 'secret' }), { code: 'ACTION_DENIED' });
  const result = await h.session.perform('LOGIN_SESSION', { ownerId:'owner-id',username: 'synthetic-owner', password: 'synthetic-password' },()=>{});
  assert.throws(() => JSON.stringify(result), { code: 'PRIVATE_HANDLE' });
  assert.deepEqual(h.session.inspectResult(result).kind, 'SESSION_BOUND');
  assert.deepEqual(h.fake.calls.selectors.slice(-3).map(row => row.slice(0, 2)), [
    ['placeholder', 'Username'], ['placeholder', 'Password'], ['role','button'],
  ]);
  await closeHarness(h);
});

test('task14_login_click_owner_cookie_and_private_fingerprint', async () => {
  const h = await startHarness();
  await assert.rejects(h.session.perform('LOGIN_FIELDS', { username: 'synthetic-owner', password: 'synthetic-password' }), { code: 'ACTION_DENIED' });
  const result = await h.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
  },()=>{});
  const inspected=h.session.inspectResult(result);
  assert.equal(inspected.kind, 'SESSION_BOUND');
  assert.match(inspected.fingerprint, /^[0-9a-f]{64}$/);
  assert.throws(() => JSON.stringify(result), { code: 'PRIVATE_HANDLE' });
  assert.deepEqual(h.fake.calls.selectors.slice(-3).map(row => row.slice(0, 2)), [
    ['placeholder', 'Username'], ['placeholder', 'Password'], ['role', 'button'],
  ]);
  const frames = Buffer.concat(h.links.logs.map(row => row.bytes)).toString();
  assert.equal(frames.includes('private-cookie'), false);
  await closeHarness(h);
});

test('task14_delayed_preauth_401_cannot_win_post_login_me_waiter', async () => {
  const h = await startHarness({ fake: { meStatuses: [401, 200] } });
  const result = await h.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
  },()=>{});
  assert.equal(h.session.inspectResult(result).kind, 'SESSION_BOUND');
  assert.deepEqual(h.fake.calls.responseCandidates, [
    { status: 401, accepted: false }, { status: 200, accepted: true },
  ]);
  await closeHarness(h);
});

test('task14_wrong_owner_and_cookie_widening_fail_closed', async () => {
  const wrongOwner = await startHarness({ fake: { ownerId: 'different-owner' } });
  await assert.rejects(wrongOwner.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
  },()=>{}), { code: 'IDENTITY_MISMATCH', workerCode: 'OWNER_MISMATCH' });
  for (const cookie of [
    { secure: false }, { httpOnly: false }, { sameSite: 'Lax' }, { path: '/api' },
    { domain: '.backend.example.test' }, { domain: 'frontend.example.test' },
  ]) {
    const h = await startHarness({ fake: { cookie } });
    await assert.rejects(h.session.perform('LOGIN_SESSION', {
      ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
    },()=>{}), { code: 'SESSION_MISMATCH', workerCode: 'COOKIE_INVALID' });
  }
});

test('task14_second_login_fails_and_continuity_uses_worker_local_cookie', async () => {
  let value = 'private-cookie';
  const h = await startHarness({ fake: { cookie: () => ({ value }) } });
  const before = await h.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
  },()=>{});
  await assert.rejects(h.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'second-password',
  },()=>{}), { code: 'REPLAY', workerCode: 'LOGIN_ALREADY_ATTEMPTED' });
  assert.equal(h.fake.calls.contexts.length, 1);
  assert.equal(Buffer.concat(h.links.logs.map(row => row.bytes)).toString().includes('private-cookie'), false);
  // The second login intentionally terminates this worker. A fresh synthetic
  // run proves continuity comparison without adding a retry path.
  const continuous = await startHarness({ fake: { cookie: () => ({ value }) } });
  const first = await continuous.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
  },()=>{});
  value = 'replacement-cookie';
  const after = await continuous.session.perform('SESSION_OBSERVATION', {});
  assert.notEqual(continuous.session.inspectResult(first).fingerprint, continuous.session.inspectResult(after).fingerprint);
  assert.equal(continuous.fake.calls.events.includes('reload'), false);
  await closeHarness(continuous);
});

test('authenticated_route_decision_keeps_body_private_and_never_overrides', async () => {
  const h = await startHarness();
  const secret = Buffer.from('{"username":"synthetic-owner","password":"synthetic-password"}');
  let continues = 0, aborts = 0, fetches = 0;
  const request = {
    method: () => 'POST', url: () => BACKEND + '/api/login',
    headers: () => ({ 'content-type': 'application/json', cookie: 'secret-cookie', 'user-agent': 'Chromium', 'sec-fetch-mode': 'cors' }),
    postDataBuffer: () => Buffer.from(secret),
  };
  await h.fake.calls.routeHandler({
    request: () => request,
    continue: async (...args) => { assert.equal(args.length, 0); continues++; },
    abort: async () => { aborts++; }, fetch: async () => { fetches++; },
  });
  assert.equal(continues, 1); assert.equal(aborts, 0); assert.equal(fetches, 0);
  assert.equal(h.decisions.length, 1);
  assert.equal(h.decisions[0].outcome, 'RESERVED');
  assert.equal(h.decisions[0].phase, A);
  assert.deepEqual(h.decisions[0].cost, { PAPER: 0, stock: 0 });
  const workerFrames = Buffer.concat(h.links.logs.filter(row => row.from === 'worker').map(row => row.bytes)).toString();
  assert.equal(workerFrames.includes('synthetic-password'), false);
  assert.equal(workerFrames.includes('secret-cookie'), false);
  assert.equal(workerFrames.includes(crypto.createHash('sha256').update(secret).digest('hex')), false);
  await closeHarness(h);
});

test('concurrent_intercepted_routes_are_serialized_on_the_original_application_pipe', async () => {
  const h=await startHarness({strictWrites:true}),dispositions=[];
  function intercepted(username){const bytes=Buffer.from(JSON.stringify({username,password:'synthetic-password'}));return {
    request:()=>({method:()=> 'POST',url:()=>BACKEND+'/api/login',headers:()=>({'content-type':'application/json','user-agent':'Chromium'}),postDataBuffer:()=>Buffer.from(bytes)}),
    continue:async()=>{dispositions.push('CONTINUE');},abort:async()=>{dispositions.push('ABORT');},
  };}
  await Promise.all([h.fake.calls.routeHandler(intercepted('first')),h.fake.calls.routeHandler(intercepted('second'))]);
  assert.equal(dispositions.length,2);
  assert.equal(decodedFrames(h.links.logs,'worker').filter(frame=>frame.type==='ROUTE').length,2);
  // The login route's phase-A ceiling is 1: the second login is denied, and that denial latches (T13 I-7).
  assert.deepEqual([...dispositions].sort(),['ABORT','CONTINUE']);
  assert.equal(await settled(()=>h.session.failureCode()!==null),true);
  assert.equal(h.session.failureCode(),'ROUTE_DENIED');
  await assert.rejects(h.session.close(),{code:'ROUTE_DENIED'});
});

test('held_admission_serializes_controller_action_before_route_decision', async () => {
  let enterJournal,releaseJournal;
  const entered=new Promise(resolve=>{enterJournal=resolve;}),journalGate=new Promise(resolve=>{releaseJournal=resolve;});
  const h=await startHarness({strictWrites:true,journal:async()=>{enterJournal();await journalGate;}});
  const bytes=Buffer.from('{"username":"route","password":"synthetic-password"}');let disposition;
  const route=h.fake.calls.routeHandler({request:()=>({method:()=> 'POST',url:()=>BACKEND+'/api/login',
    headers:()=>({'content-type':'application/json'}),postDataBuffer:()=>Buffer.from(bytes)}),
    continue:async()=>{disposition='CONTINUE';},abort:async()=>{disposition='ABORT';}});
  await entered;
  const releaseWrite=h.links.controller.holdNextWrite();
  const action=h.session.perform('LOGIN_SESSION',{ownerId:'owner-id',username:'synthetic-owner',password:'synthetic-password'},()=>{});
  await new Promise(resolve=>setImmediate(resolve));
  releaseJournal();await new Promise(resolve=>setImmediate(resolve));releaseWrite();
  await Promise.all([route,action]);assert.ok(['CONTINUE','ABORT'].includes(disposition));
  assert.deepEqual(decodedFrames(h.links.logs,'controller').filter(frame=>['ACTION','DECISION'].includes(frame.type)).map(frame=>frame.type),['ACTION','DECISION']);
  await closeHarness(h);
});

test('invalid_or_oversize_login_body_aborts_without_controller_admission', async () => {
  for (const body of [
    Buffer.from('{"username":"one","username":"two","password":"value"}'),
    Buffer.from('{"username":"user","password":"' + 'x'.repeat(16384) + '"}'),
  ]) {
    const h = await startHarness();
    let aborts = 0, continues = 0;
    const request = {
      method: () => 'POST', url: () => BACKEND + '/api/login',
      headers: () => ({ 'content-type': 'application/json' }), postDataBuffer: () => Buffer.from(body),
    };
    await h.fake.calls.routeHandler({ request: () => request, continue: async () => { continues++; }, abort: async () => { aborts++; } });
    assert.equal(aborts, 1); assert.equal(continues, 0); assert.equal(h.decisions.length, 0);
    assert.equal(Buffer.concat(h.links.logs.map(row => row.bytes)).toString().includes(crypto.createHash('sha256').update(body).digest('hex')), false);
    await closeHarness(h);
  }
});

test('only_one_action_may_be_in_flight', async () => {
  const h = await startHarness();
  const first = h.session.perform('LOGIN_SESSION', { ownerId:'owner-id',username: 'synthetic-owner', password: 'secret' },()=>{});
  await assert.rejects(h.session.perform('LOGIN_SESSION', { ownerId:'owner-id',username: 'synthetic-owner', password: 'secret' },()=>{}), { code: 'ACTION_DENIED' });
  await first;
  await closeHarness(h);
});

test('malformed_authenticated_channel_input_stops_original_role', async () => {
  const h = await startHarness();
  const body = Buffer.from('{}', 'ascii'), prefix = Buffer.alloc(4); prefix.writeUInt32BE(body.length);
  await h.links.worker.write(Buffer.concat([prefix, body]));
  for (let attempt = 0; attempt < 10 && h.stops() === 0; attempt++) await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.stops(), 1);
  assert.equal(h.session.failureCode(), 'INVALID_FRAME');
  await assert.rejects(h.session.perform('LOGIN_SESSION', { ownerId:'owner-id',username: 'user', password: 'secret' },()=>{}), { code: 'INVALID_FRAME' });
  assert.equal(decodedFrames(h.links.logs, 'controller').some(frame => frame.type === 'ACTION'), false);
});

test('action_frame_with_a_raw_byte_above_0x7f_is_refused_before_fill', async () => {
  // Task 18 F1 (RB-I1): the worker reads only printable-ASCII frames. The same LOGIN_SESSION frame at the worker's next
  // sequence is accepted and typed exactly when `ä` and `ö` travel as \u escapes, and refused (FRAME_DENIED, nothing
  // typed) when they travel as raw UTF-8 bytes. Their UTF-8 bytes with the high bit cleared are printable ASCII
  // (C3 A4 -> 'C' '$', C3 B6 -> 'C' '6'), so only the byte check, never JSON.parse, can refuse the raw form.
  const secret = 'pässwörd';
  for (const form of ['escaped', 'raw']) {
    const h = await startHarness();
    const sequence = decodedFrames(h.links.logs, 'controller').length + 1;
    const text = canonical({ version: 1, runId: h.runId, sequence, type: 'ACTION', payload: { actionId: 1, action: 'LOGIN_SESSION',
      payload: { ownerId: 'owner-id', password: secret, username: 'synthetic-owner' } } });
    const body = form === 'raw' ? Buffer.from(text, 'utf8') :
      Buffer.from(text.replace(/[\u007f-\uffff]/g, unit => '\\u' + unit.charCodeAt(0).toString(16).padStart(4, '0')), 'ascii');
    assert.equal(body.some(value => value > 0x7f), form === 'raw');
    const prefix = Buffer.alloc(4); prefix.writeUInt32BE(body.length);
    await h.links.controller.write(Buffer.concat([prefix, body]));
    const typed = () => h.fake.calls.selectors.filter(row => row[0] === 'placeholder' && row[1] === 'Password');
    if (form === 'escaped') {
      assert.equal(await settled(() => typed().length === 1), true, 'the escaped frame is typed');
      assert.equal(typed()[0][2], secret);
    } else {
      // Bounded: the worker's terminal ERROR (or, if a raw frame were ever read, its FILLED for an action the controller
      // never sent) latches the controller. Nothing may be typed; only then is the worker result awaited.
      assert.equal(await settled(() => h.session.failureCode() !== null), true, 'the controller latches');
      assert.equal(h.fake.calls.selectors.some(row => row[0] === 'placeholder'), false, 'nothing is typed');
      assert.equal(h.session.failureCode(), 'INVALID_FRAME');
      assert.deepEqual({ ...(await h.workerResult) }, { status: 'FAILED', code: 'FRAME_DENIED' });
    }
  }
});

test('worker_route_frame_carries_non_ascii_header_value_exactly_never_a_lookalike', async () => {
  // Task 18 F1 (RB-I1): the worker's canonical() escapes too. `š` is U+0161, whose low byte is 'a': the old low-byte
  // encoding turned the header value `špplication/json` into the admitted `application/json` while the browser would
  // send the real value. The ROUTE frame now carries the exact value as a \u escape (printable ASCII only), and the
  // request is aborted and latches ROUTE_DENIED (role-ports refuses escaped non-ASCII evidence; the policy admits
  // only the exact accept values).
  const h = await startHarness();
  let disposition;
  await h.fake.calls.routeHandler({
    request: () => ({ method: () => 'GET', url: () => BACKEND + '/api/me',
      headers: () => ({ accept: 'špplication/json', origin: FRONTEND }), postDataBuffer: () => null }),
    continue: async () => { disposition = 'CONTINUE'; }, abort: async () => { disposition = 'ABORT'; },
  });
  const routes = h.links.logs.filter(row => row.from === 'worker').map(row => row.bytes.subarray(4))
    .filter(body => body.toString('ascii').includes('"type":"ROUTE"'));
  assert.equal(routes.length, 1);
  assert.equal(routes[0].every(value => value >= 0x20 && value <= 0x7e), true);
  assert.equal(routes[0].toString('ascii').includes('["accept","\\u0161pplication/json"]'), true, routes[0].toString('ascii'));
  assert.deepEqual(JSON.parse(routes[0].toString('ascii')).payload.headers, [['accept', 'špplication/json'], ['origin', FRONTEND]]);
  assert.equal(disposition, 'ABORT');
  assert.equal(await settled(() => h.session.failureCode() !== null), true);
  assert.equal(h.session.failureCode(), 'ROUTE_DENIED');
});

test('tampered_runtime_pipe_or_body_fails_closed', async () => {
  const api = controller();
  const badRuntimeValue = JSON.parse(JSON.stringify(api.RUNTIME_PINS));
  badRuntimeValue.chromium.executableSha256 = '0'.repeat(64);
  const badRuntime = trustedConfig(api, { runtime: badRuntimeValue });
  let activated = 0;
  await assert.rejects(api.openBrowser(badRuntime, {
    rolePort: { async activateOnce() { activated++; } }, grant: Object.freeze({}), admissionPort: Object.freeze({}),
  }), { code: 'RUNTIME_IDENTITY_MISMATCH' });
  assert.equal(activated, 0);
  await assert.rejects(startHarness({ audit: topology({ maxFrameBytes: 65536 }) }), { code: 'HANDOFF_DENIED' });

  let bytes = Buffer.from('{"username":"synthetic-owner","password":"first"}');
  let mutate;
  const h = await startHarness({ journal: async () => { mutate(); await new Promise(resolve => setImmediate(resolve)); } });
  let aborts = 0, continues = 0;
  const gate = new Promise(resolve => { mutate = () => { bytes = Buffer.from('{"username":"synthetic-owner","password":"changed"}'); resolve(); }; });
  const request = { method: () => 'POST', url: () => BACKEND + '/api/login', headers: () => ({ 'content-type': 'application/json' }), postDataBuffer: () => bytes };
  await Promise.all([gate, h.fake.calls.routeHandler({ request: () => request, continue: async () => { continues++; }, abort: async () => { aborts++; } })]);
  assert.equal(continues, 0); assert.equal(aborts, 1);
  await closeHarness(h);
});

test('task15_observe_view_action_is_fixed_and_nominal', async () => {
  const h = await startHarness();
  assert.equal(h.session.assertBinding({ runId: h.runId, configIdentity: '3'.repeat(64) }), true);
  assert.throws(() => h.session.assertBinding({ runId: '0'.repeat(32), configIdentity: '3'.repeat(64) }), { code: 'IDENTITY_MISMATCH' });
  await h.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
  }, () => {});
  await assert.rejects(h.session.perform('OBSERVE_VIEW', {
    phase: 'OBSERVE_BEFORE_RESTART', view: 'SETTINGS',
  }), { code: 'ACTION_DENIED' });
  await assert.rejects(h.session.perform('OBSERVE_VIEW', {
    phase: 'OBSERVE_AFTER_RESTART', view: 'PORTFOLIO',
  }), { code: 'ACTION_DENIED' });
  await ready(h.session);
  const result = await h.session.perform('OBSERVE_VIEW', {
    phase: 'OBSERVE_BEFORE_RESTART', view: 'ROBO',
  });
  const inspected = h.session.inspectResult(result);
  assert.equal(inspected.kind, 'VIEW_OBSERVED');
  assert.equal(inspected.view, 'ROBO');
  assert.equal(inspected.routeCount, 7);
  await closeHarness(h);
});

test('task15_secondary_views_use_spa_links_without_extra_document_or_owner_load', async () => {
  const h=await startHarness();
  await h.session.perform('LOGIN_SESSION',{
    ownerId:'owner-id',username:'synthetic-owner',password:'synthetic-password',
  },()=>{});
  await ready(h.session);
  await h.session.perform('OBSERVE_VIEW',{phase:'OBSERVE_BEFORE_RESTART',view:'ROBO'});
  const afterRobo=h.fake.calls.events.filter(event=>event.startsWith('goto:')).length;
  await h.session.perform('OBSERVE_VIEW',{phase:'OBSERVE_BEFORE_RESTART',view:'PORTFOLIO'});
  await h.session.perform('OBSERVE_VIEW',{phase:'OBSERVE_BEFORE_RESTART',view:'ACTIVITY'});
  assert.equal(h.fake.calls.events.filter(event=>event.startsWith('goto:')).length,afterRobo);
  assert.deepEqual(h.fake.calls.selectors.filter(row=>row[0]==='role'&&row[1]==='link').map(row=>row[2].name),['Robo Trader','Portfolio','Activity']);
  await closeHarness(h);
});

test('task15_activity_rows_without_exact_paper_source_fail_closed', async () => {
  const h = await startHarness({ fake: { observationBodies: {
    '/api/paper-trades/orders': [{ symbol: 'AAPL' }],
  } } });
  await h.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
  }, () => {});
  await ready(h.session);
  await assert.rejects(h.session.perform('OBSERVE_VIEW', {
    phase: 'OBSERVE_BEFORE_RESTART', view: 'ACTIVITY',
  }), { code: 'OBSERVATION_FAILED' });

  const wrongNotifications = await startHarness({ fake: { observationBodies: {
    '/api/robotrader/notifications': { events: [], executionSource: 'local-simulation' },
  } } });
  await wrongNotifications.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
  }, () => {});
  await ready(wrongNotifications.session);
  await assert.rejects(wrongNotifications.session.perform('OBSERVE_VIEW', {
    phase: 'OBSERVE_BEFORE_RESTART', view: 'ACTIVITY',
  }), { code: 'OBSERVATION_FAILED' });
});

test('task15_changed_cookie_fails_before_readiness_or_view_navigation', async () => {
  let value='private-cookie';const h=await startHarness({fake:{cookie:()=>({value})}});
  await h.session.perform('LOGIN_SESSION', {
    ownerId:'owner-id',username:'synthetic-owner',password:'synthetic-password',
  },()=>{});
  const before=h.fake.calls.events.filter(event=>event.startsWith('goto:')).length;value='replacement-cookie';
  // Task 17: readiness is its own action now; a changed cookie fails it before the readiness GET.
  await assert.rejects(ready(h.session),{code:'SESSION_MISMATCH',workerCode:'SESSION_CHANGED'});
  assert.equal(h.fake.calls.events.filter(event=>event.startsWith('goto:')).length,before);
  assert.equal(h.fake.calls.events.filter(event=>event.startsWith('evaluate:')).length,0);
  // After a passing readiness, a changed cookie still fails the view before its navigation.
  value='private-cookie';const viewed=await startHarness({fake:{cookie:()=>({value})}});
  await viewed.session.perform('LOGIN_SESSION',login(),()=>{});await ready(viewed.session);
  const evaluated=viewed.fake.calls.events.filter(event=>event.startsWith('evaluate:')).length;value='replacement-cookie';
  await assert.rejects(viewed.session.perform('OBSERVE_VIEW',{phase:'OBSERVE_BEFORE_RESTART',view:'ROBO'}),{code:'SESSION_MISMATCH',workerCode:'SESSION_CHANGED'});
  assert.equal(viewed.fake.calls.selectors.some(row=>row[0]==='role'&&row[1]==='link'),false);
  assert.equal(viewed.fake.calls.events.filter(event=>event.startsWith('evaluate:')).length,evaluated);
});

test('task15_observation_navigation_keeps_route_decision_loop_live', async () => {
  const h = await startHarness({ fake: { routeOnObservation: 'first' } });
  await h.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
  }, () => {});
  // Task 17: the readiness fixed GET is the first observation request; it now belongs to SESSION_READINESS.
  const action = ready(h.session);
  const outcome = await Promise.race([
    action.then(() => 'DONE',error=>'ERROR:'+error.code),
    new Promise(resolve => setTimeout(() => resolve('BLOCKED'), 100)),
  ]);
  assert.equal(outcome, 'ERROR:ROUTE_DENIED');
  // The controller's latch can reject the action before the worker's route handler records its abort.
  assert.equal(await settled(() => h.fake.calls.observationRouteDispositions?.length === 1), true);
  assert.equal(h.session.failureCode(), 'ROUTE_DENIED');
  assert.deepEqual(h.fake.calls.observationRouteDispositions, ['ABORT']);
});

test('task15_rendered_counts_require_each_visible_row_and_portfolio_chart', async () => {
  const bodies = {
    '/api/paper-trades/orders': [
      { _id:'order-1',symbol:'AAPL',side:'buy',qty:1,status:'open',orderType:'market',filledQty:0,fillPrice:null,
        createdAt:'2026-10-04T00:00:00.000Z',broker:'alpaca',executionSource:'alpaca-paper' },
      { _id:'order-2',symbol:'AAPL',side:'buy',qty:1,status:'open',orderType:'market',filledQty:0,fillPrice:null,
        createdAt:'2026-10-04T00:01:00.000Z',broker:'alpaca',executionSource:'alpaca-paper' },
    ],
  };
  const missingRow = await startHarness({ fake: { observationBodies: bodies, textCounts: { AAPL: 1 } } });
  await missingRow.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
  }, () => {}); await ready(missingRow.session);
  await assert.rejects(missingRow.session.perform('OBSERVE_VIEW', {
    phase: 'OBSERVE_BEFORE_RESTART', view: 'ACTIVITY',
  }), { code: 'OBSERVATION_FAILED' });

  const visibleRows = await startHarness({ fake: { observationBodies: bodies, textCounts: { AAPL: 2 } } });
  await visibleRows.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
  }, () => {}); await ready(visibleRows.session);
  const visible = await visibleRows.session.perform('OBSERVE_VIEW', {
    phase: 'OBSERVE_BEFORE_RESTART', view: 'ACTIVITY',
  });
  assert.equal(visibleRows.session.inspectResult(visible).renderedCount, 2);
  await closeHarness(visibleRows);

  const missingChart = await startHarness({ fake: { missingChart: true, observationBodies: {
    '/api/paper-trades/equity': [{ timestamp: '2026-10-04T00:00:00.000Z', equity: 100,
      broker: 'alpaca', executionSource: 'alpaca-paper' }],
  } } });
  await missingChart.session.perform('LOGIN_SESSION', {
    ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
  }, () => {}); await ready(missingChart.session);
  await assert.rejects(missingChart.session.perform('OBSERVE_VIEW', {
    phase: 'OBSERVE_BEFORE_RESTART', view: 'PORTFOLIO',
  }), { code: 'OBSERVATION_FAILED' });

  const inconsistentChart = await startHarness({ fake: { chartPath:'M0,-100L1,-50',observationBodies: {
    '/api/paper-trades/equity': [
      { timestamp:'2026-10-04T00:00:00.000Z',equity:100,broker:'alpaca',executionSource:'alpaca-paper' },
      { timestamp:'2026-10-04T00:01:00.000Z',equity:200,broker:'alpaca',executionSource:'alpaca-paper' },
    ],
  } } });
  await inconsistentChart.session.perform('LOGIN_SESSION', {
    ownerId:'owner-id',username:'synthetic-owner',password:'synthetic-password',
  },()=>{}); await ready(inconsistentChart.session);
  await assert.rejects(inconsistentChart.session.perform('OBSERVE_VIEW', {
    phase:'OBSERVE_BEFORE_RESTART',view:'PORTFOLIO',
  }),{code:'OBSERVATION_FAILED'});

  const distortedChart = await startHarness({ fake: { chartPath:'M0,100L1,99L2,0',observationBodies: {
    '/api/paper-trades/equity': [
      { timestamp:'2026-10-04T00:00:00.000Z',equity:100,broker:'alpaca',executionSource:'alpaca-paper' },
      { timestamp:'2026-10-04T00:01:00.000Z',equity:200,broker:'alpaca',executionSource:'alpaca-paper' },
      { timestamp:'2026-10-04T00:02:00.000Z',equity:300,broker:'alpaca',executionSource:'alpaca-paper' },
    ],
  } } });
  await distortedChart.session.perform('LOGIN_SESSION', {
    ownerId:'owner-id',username:'synthetic-owner',password:'synthetic-password',
  },()=>{}); await ready(distortedChart.session);
  await assert.rejects(distortedChart.session.perform('OBSERVE_VIEW', {
    phase:'OBSERVE_BEFORE_RESTART',view:'PORTFOLIO',
  }),{code:'OBSERVATION_FAILED'});

  const hiddenEmptyState = await startHarness({ fake: { hiddenText:'No open positions yet.' } });
  await hiddenEmptyState.session.perform('LOGIN_SESSION', {
    ownerId:'owner-id',username:'synthetic-owner',password:'synthetic-password',
  },()=>{}); await ready(hiddenEmptyState.session);
  await assert.rejects(hiddenEmptyState.session.perform('OBSERVE_VIEW', {
    phase:'OBSERVE_BEFORE_RESTART',view:'PORTFOLIO',
  }),{code:'OBSERVATION_FAILED'});
});

test('task15_robo_render_proof_matches_frontend_filters_limits_and_order_labels', async () => {
  const instant='2026-10-04T00:00:00.000Z';
  const decisions=Array.from({length:11},(_,index)=>({_id:'decision-'+index,environment:'paper',symbol:'D'+index,
    status:'approved',confidenceScore:80,rewardRiskRatio:null,reasoningSummary:null,decidedAt:instant}));
  const orders=Array.from({length:10},(_,index)=>({_id:'order-'+index,environment:'paper',executionSource:'alpaca-paper',
    broker:'alpaca',symbol:'O'+index,side:'buy',status:index===0?'rejected':'open',orderType:'market',timeInForce:'day',
    clientOrderId:null,externalOrderId:null}));
  const positions=Array.from({length:9},(_,index)=>({symbol:'P'+index,qty:'1',market_value:'100',side:'long'}));
  const reconciliation=Array.from({length:5},(_,index)=>({_id:'recon-'+index,environment:'paper',symbol:'R'+index,side:'buy',
    status:'open',reconciliationStatus:'matched',discrepancy:null,lastReconciledAt:instant,updatedAt:instant,createdAt:instant}));
  const h=await startHarness({fake:{observationBodies:{
    '/api/robotrader/decisions?environment=paper&limit=25':{decisions},
    '/api/robotrader/orders?environment=paper&limit=25':{orders},
    '/api/robotrader/performance?environment=paper':{account:{id:'paper-account',status:'ACTIVE',cash:'100',equity:'100',buying_power:'100'},
      summary:{decisions:11,submittedOrders:9,filledOrders:0,rejectedDecisions:0,lastRunAt:null},positions,brokerError:null},
    '/api/robotrader/reconciliation-status?environment=paper':{summary:{total:5,pending:0,discrepancies:0,lastReconciledAt:instant},
      orders:reconciliation,latestDiscrepancies:[],historicalDiscrepancies:[]},
  }}});
  await h.session.perform('LOGIN_SESSION',{ownerId:'owner-id',username:'synthetic-owner',password:'synthetic-password'},()=>{}); await ready(h.session);
  const result=await h.session.perform('OBSERVE_VIEW',{phase:'OBSERVE_BEFORE_RESTART',view:'ROBO'});
  assert.equal(h.session.inspectResult(result).renderedCount,30);
  assert.equal(h.fake.calls.selectors.some(row=>row[0]==='text'&&row[1]==='BUY O1'&&row[2].exact===true),true);
  await closeHarness(h);
});

test('task15_malformed_portfolio_history_and_missing_activity_row_identity_fail', async () => {
  for (const observationBodies of [
    { '/api/paper-trades/equity': [{}] },
    { '/api/paper-trades/orders': [{ broker: 'alpaca', executionSource: 'alpaca-paper' }] },
  ]) {
    const h = await startHarness({ fake: { observationBodies } });
    await h.session.perform('LOGIN_SESSION', {
      ownerId: 'owner-id', username: 'synthetic-owner', password: 'synthetic-password',
    }, () => {}); await ready(h.session);
    const view = Object.hasOwn(observationBodies, '/api/paper-trades/equity') ? 'PORTFOLIO' : 'ACTIVITY';
    await assert.rejects(h.session.perform('OBSERVE_VIEW', {
      phase: 'OBSERVE_BEFORE_RESTART', view,
    }), { code: 'OBSERVATION_FAILED' });
  }
});

// ---- Task 15 (Stage 1 remediation): routing, headers and asset integrity ----

test('authorization_x_header_and_method_override_abort_locally', async () => {
  // T13 I-2 / review D3: credential and method-override headers never reach admission or the network.
  const body = Buffer.from('{"username":"synthetic-owner","password":"synthetic-password"}');
  for (const extra of [
    { authorization: 'Bearer other-identity-jwt', 'x-http-method-override': 'DELETE', 'x-arbitrary': '1' },
    { authorization: 'Bearer other-identity-jwt' },
    { Authorization: 'Bearer other-identity-jwt' },
    { 'proxy-authorization': 'Basic c3ludGhldGljOnZhbHVl' },
    { 'x-http-method-override': 'DELETE' },
    { 'x-method-override': 'DELETE' },
    { 'x-arbitrary': '1' },
    { 'X-Requested-With': 'XMLHttpRequest' },
  ]) {
    const h = await startHarness();
    let continues = 0, aborts = 0;
    await h.fake.calls.routeHandler({
      request: () => ({ method: () => 'POST', url: () => BACKEND + '/api/login',
        headers: () => ({ 'content-type': 'application/json', ...extra }), postDataBuffer: () => Buffer.from(body) }),
      continue: async () => { continues++; }, abort: async () => { aborts++; },
    });
    assert.deepEqual([continues, aborts], [0, 1], JSON.stringify(extra));
    assert.equal(decodedFrames(h.links.logs, 'worker').filter(frame => frame.type === 'ROUTE').length, 0, JSON.stringify(extra));
    assert.equal(h.decisions.length, 0);
    await closeHarness(h);
  }
});

test('non_generated_headers_reach_controller_admission', async () => {
  // T13 I-2: only the fixed browser-generated headers are withheld; every other header is a ROUTE fact.
  const h = await startHarness();
  const generated = { 'user-agent': 'Chromium', 'accept-language': 'en-US', 'accept-encoding': 'gzip, br', referer: FRONTEND + '/login',
    cookie: 'secret-cookie', 'sec-ch-ua': '"Chromium";v="145"', 'sec-ch-ua-mobile': '?0', 'sec-ch-ua-platform': '"Linux"',
    'sec-fetch-site': 'same-site', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty', 'sec-fetch-user': '?1', 'upgrade-insecure-requests': '1' };
  const dispositions = [];
  const send = extra => h.fake.calls.routeHandler({
    request: () => ({ method: () => 'GET', url: () => BACKEND + '/api/me',
      headers: () => ({ accept: 'application/json', origin: FRONTEND, ...generated, ...extra }), postDataBuffer: () => null }),
    continue: async () => { dispositions.push('CONTINUE'); }, abort: async () => { dispositions.push('ABORT'); },
  });
  await send({});
  await send({ foo: 'bar' });
  const routes = decodedFrames(h.links.logs, 'worker').filter(frame => frame.type === 'ROUTE');
  assert.deepEqual(routes.map(frame => frame.payload.headers), [
    [['accept', 'application/json'], ['origin', FRONTEND]],
    [['accept', 'application/json'], ['foo', 'bar'], ['origin', FRONTEND]],
  ]);
  assert.equal(Buffer.concat(h.links.logs.map(row => row.bytes)).toString().includes('secret-cookie'), false);
  // The same request is admitted without `foo`; with it, the policy allowlist denies it and the denial latches.
  assert.deepEqual(dispositions, ['CONTINUE', 'ABORT']);
  assert.equal(await settled(() => h.session.failureCode() !== null), true);
  assert.equal(h.session.failureCode(), 'ROUTE_DENIED');
  assert.equal(await settled(() => h.stops() === 1), true);
});

test('login_document_bytes_validated_against_index_entry', async () => {
  // T13 I-3: SPA documents carry index.html bytes and are validated against the signed /index.html entry.
  const h = await startHarness();
  const index = h.assetProofs.filter(row => row.entry.path === '/index.html');
  assert.equal(index.length, 1);
  assert.deepEqual([...index[0].body], [...INDEX_BODY]);
  assert.equal(index[0].contentType, 'text/html');
  assert.equal(h.fake.calls.documentBodies, 1);
  // Every other SPA document path (/, and the fixed view paths) is validated the same way, for the whole run.
  for (const documentPath of ['/', '/robo', '/portfolio', '/activity']) {
    await h.fake.contextHandlers.response({ url: () => FRONTEND + documentPath, status: () => 200, body: async () => Buffer.from(INDEX_BODY),
      headers: () => ({ 'content-type': 'text/html; charset=utf-8' }) });
  }
  assert.equal(await settled(() => h.assetProofs.filter(row => row.entry.path === '/index.html').length === 5), true);
  assert.equal(h.session.failureCode(), null);
  await closeHarness(h);

  const tampered = Buffer.from(INDEX_BODY); tampered[tampered.length - 8] ^= 0x01;
  const observed = {};
  await assert.rejects(startHarness({ fake: { documentBody: tampered }, observed }), { code: 'OBSERVATION_FAILED' });
  const checked = observed.assetProofs.filter(row => row.entry.path === '/index.html');
  assert.equal(checked.length, 1);
  assert.deepEqual([...checked[0].body], [...tampered]);
  assert.equal(decodedFrames(observed.links.logs, 'worker').some(frame => ['ASSETS', 'READY'].includes(frame.type)), false);
  assert.deepEqual({ ...(await observed.workerResult) }, { status: 'FAILED', code: 'OBSERVATION_FAILED' });
  assert.equal(observed.fake.calls.contextCloses, 1);
  assert.equal(observed.fake.calls.browserCloses, 1);
  assert.equal(observed.stops(), 1);

  // Without a signed /index.html entry a document can never be validated, so READY is never reached:
  // neither when the /login document arrives, nor when no document response is seen at all.
  for (const fake of [{}, { noDocumentResponse: true }]) {
    const unsigned = {};
    await assert.rejects(startHarness({ indexAsset: false, fake, observed: unsigned }), { code: 'OBSERVATION_FAILED' }, JSON.stringify(fake));
    assert.equal(decodedFrames(unsigned.links.logs, 'worker').some(frame => ['ASSETS', 'READY'].includes(frame.type)), false);
    assert.deepEqual(unsigned.assetProofs.map(row => row.entry.path), ['/static/js/main.js']);
    assert.equal(unsigned.stops(), 1);
  }
});

test('post_ready_asset_tamper_latches_and_fails_next_action', async () => {
  // T13 I-3 / review D2: manifest assets are validated for the whole run, repeats included.
  const h = await startHarness();
  const before = h.assetProofs.length;
  await h.fake.contextHandlers.response({ url: () => FRONTEND + '/static/js/main.js', status: () => 200, body: async () => Buffer.from('abc'),
    headers: () => ({ 'content-type': 'application/javascript' }) });
  assert.equal(await settled(() => h.assetProofs.length === before + 1), true);
  for (let turn = 0; turn < 20; turn++) await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.session.failureCode(), null, 'a valid repeat must not latch');
  await h.fake.contextHandlers.response({ url: () => FRONTEND + '/static/js/main.js', status: () => 200, body: async () => Buffer.from('EVIL-REPLACEMENT-SCRIPT'),
    headers: () => ({ 'content-type': 'application/javascript' }) });
  assert.equal(await settled(() => h.session.failureCode() !== null), true);
  assert.equal(h.assetProofs.length, before + 2);
  assert.deepEqual([...h.assetProofs[before + 1].body], [...Buffer.from('EVIL-REPLACEMENT-SCRIPT')]);
  assert.equal(h.session.failureCode(), 'OBSERVATION_FAILED');
  let filled = 0;
  await assert.rejects(h.session.perform('LOGIN_SESSION', login(), () => { filled++; }), { code: 'OBSERVATION_FAILED' });
  assert.equal(filled, 0);
  assert.equal(decodedFrames(h.links.logs, 'controller').some(frame => frame.type === 'ACTION'), false);
  await assert.rejects(h.session.close(), { code: 'OBSERVATION_FAILED' });
  assert.deepEqual({ ...(await h.workerResult) }, { status: 'FAILED', code: 'OBSERVATION_FAILED' });
  assert.equal(h.fake.calls.contextCloses, 1);
  assert.equal(h.fake.calls.browserCloses, 1);
  assert.equal(h.stops(), 1);
});

test('route_denial_latches_session_and_fails_next_perform', async () => {
  // T13 I-7 / review D7: an admission denial is terminal ROUTE_DENIED, not a swallowed ABORT.
  const h = await startHarness();
  await h.session.perform('LOGIN_SESSION', login(), () => {});
  let disposition;
  await h.fake.calls.routeHandler({
    request: () => ({ method: () => 'POST', url: () => BACKEND + '/api/trade', headers: () => ({ 'content-type': 'application/json' }), postDataBuffer: () => null }),
    continue: async () => { disposition = 'CONTINUE'; }, abort: async () => { disposition = 'ABORT'; },
  });
  assert.equal(disposition, 'ABORT');
  await settled(() => h.stops() === 1);
  await assert.rejects(h.session.perform('OBSERVE_VIEW', { phase: 'OBSERVE_BEFORE_RESTART', view: 'ROBO' }), { code: 'ROUTE_DENIED' });
  assert.equal(decodedFrames(h.links.logs, 'controller').filter(frame => frame.type === 'ACTION').length, 1);
  assert.equal(h.session.failureCode(), 'ROUTE_DENIED');
  assert.equal(h.stops(), 1);
  await assert.rejects(h.session.close(), { code: 'ROUTE_DENIED' });
  assert.equal(h.stops(), 1);

  // An expected timer abort (market status in LOGOUT) is an ABORT that does not latch.
  const timer = await startHarness({ phase: 'LOGOUT' });
  let timerDisposition;
  await timer.fake.calls.routeHandler({
    request: () => ({ method: () => 'GET', url: () => BACKEND + '/api/market/status', headers: () => ({ accept: 'application/json' }), postDataBuffer: () => null }),
    continue: async () => { timerDisposition = 'CONTINUE'; }, abort: async () => { timerDisposition = 'ABORT'; },
  });
  assert.equal(timerDisposition, 'ABORT');
  for (let turn = 0; turn < 20; turn++) await new Promise(resolve => setImmediate(resolve));
  assert.equal(timer.session.failureCode(), null);
  assert.equal(timer.session.inspectResult(await timer.session.perform('LOGIN_SESSION', login(), () => {})).kind, 'SESSION_BOUND');
  await closeHarness(timer);
  assert.equal(timer.stops(), 1);
});

test('replayed_market_timer_request_aborts_as_replay_private_without_latch', async () => {
  // Task 18 F2 (RB-M1, deferred Task 15 m4): the frontend market timer (frontend/src/hooks/useMarketStatus.js, every
  // 30 s) replays /api/market/status in every real run. In OBSERVE_BEFORE_RESTART the first request takes the route's
  // one B slot (CONTINUE); once its response is the phase's market response, every later timer request is a private
  // replay (route-policy MARKET_RESPONSE): admission answers {decision: 'ABORT', reason: 'REPLAY_PRIVATE'}, the
  // controller answers ABORT and nothing latches. Six replays exceed B's four timer-abort slots (contracts/routes.json
  // abortCeilings.B), so none of them can be an ABORT_EXPECTED timer abort.
  const h = await startHarness({ phase: 'OBSERVE_BEFORE_RESTART' });
  const market = async () => {
    let disposition;
    await h.fake.calls.routeHandler({
      request: () => ({ method: () => 'GET', url: () => BACKEND + '/api/market/status', headers: () => ({ accept: 'application/json' }), postDataBuffer: () => null }),
      continue: async () => { disposition = 'CONTINUE'; }, abort: async () => { disposition = 'ABORT'; },
    });
    return disposition;
  };
  assert.equal(await market(), 'CONTINUE');
  const first = decodedFrames(h.links.logs, 'worker').filter(frame => frame.type === 'ROUTE').map(frame => frame.payload);
  assert.equal(first.length, 1);
  const f = h.routeFixture;
  f.state.marketResponse = f.brand('marketResponse', { requestId: first[0].requestId, sequence: first[0].sequence, runId: h.runId,
    phase: 'OBSERVE_BEFORE_RESTART', sessionHandle: f.state.sessionHandle, sessionEpoch: f.state.sessionEpoch,
    policyEpoch: f.state.policyEpoch, gateEpoch: f.state.gateEpoch, receivedAt: f.time.monotonicMs, asOf: f.time.wallMs,
    status: 200, source: 'PAPER', marketState: 'OPEN', schemaValid: true });
  for (let replay = 1; replay <= 6; replay++) {
    assert.equal(await market(), 'ABORT', 'replay ' + replay);
    for (let turn = 0; turn < 20; turn++) await new Promise(resolve => setImmediate(resolve));
    assert.equal(h.session.failureCode(), null, 'replay ' + replay + ' must not latch');
  }
  assert.deepEqual(decodedFrames(h.links.logs, 'controller').filter(frame => frame.type === 'DECISION').map(frame => frame.payload.decision),
    ['CONTINUE', 'ABORT', 'ABORT', 'ABORT', 'ABORT', 'ABORT', 'ABORT']);
  // Only the first request reserved budget; a private replay reserves nothing.
  assert.deepEqual(h.decisions.map(row => [row.routeId, row.phase, row.outcome]), [['market-status', 'OBSERVE_BEFORE_RESTART', 'RESERVED']]);
  assert.equal(h.stops(), 0);
  // The session is still live: a following action succeeds.
  assert.equal(h.session.inspectResult(await h.session.perform('LOGIN_SESSION', login(), () => {})).kind, 'SESSION_BOUND');
  await closeHarness(h);
  assert.equal(h.stops(), 1);
});

test('startup_and_perform_bounded_by_run_expiry', async () => {
  // T13 m-6: the run binding's expiry (wall 200 here) bounds worker startup, controller startup and perform.
  const worker = steppedClock(), workerObserved = {};
  const workerStart = startHarness({ workerClock: worker.clock, observed: workerObserved,
    fake: { gotoHang: () => worker.set([250, 1090]) } });
  assert.equal(await within(workerStart, 2000), 'REJECTED:EXPIRED');
  assert.deepEqual({ ...(await workerObserved.workerResult) }, { status: 'FAILED', code: 'EXPIRED' });
  assert.equal(workerObserved.fake.calls.contextCloses, 1);
  assert.equal(workerObserved.fake.calls.browserCloses, 1);
  assert.equal(workerObserved.stops(), 1);

  const control = steppedClock(), stalled = steppedClock(), controlObserved = {};
  const controlStart = startHarness({ controllerClock: control.clock, workerClock: stalled.clock, observed: controlObserved,
    fake: { gotoHang: () => control.set([200, 1040]) } });
  assert.equal(await within(controlStart, 2000), 'REJECTED:EXPIRED');
  assert.equal(controlObserved.stops(), 1);
  stalled.set([200, 1040]);
  assert.deepEqual({ ...(await controlObserved.workerResult) }, { status: 'FAILED', code: 'EXPIRED' });

  const clock = steppedClock();
  const h = await startHarness({ controllerClock: clock.clock, fake: { evaluateHang: () => clock.set([201, 1041]) } });
  await h.session.perform('LOGIN_SESSION', login(), () => {});
  const actions = () => decodedFrames(h.links.logs, 'controller').filter(frame => frame.type === 'ACTION').length;
  // Task 17: the first fixed GET (readiness) now belongs to SESSION_READINESS; it hangs past expiry.
  assert.equal(await within(ready(h.session), 2000), 'REJECTED:EXPIRED');
  assert.equal(h.session.failureCode(), 'EXPIRED');
  assert.equal(await settled(() => h.stops() === 1), true);
  const sent = actions();
  await assert.rejects(h.session.perform('SESSION_OBSERVATION', {}), { code: 'EXPIRED' });
  assert.equal(actions(), sent);
  await assert.rejects(h.session.close(), { code: 'EXPIRED' });

  // A perform that starts after expiry is refused before any ACTION frame.
  const late = steppedClock(), lateHarness = await startHarness({ controllerClock: late.clock });
  late.set([200, 1040]);
  await assert.rejects(lateHarness.session.perform('LOGIN_SESSION', login(), () => {}), { code: 'EXPIRED' });
  assert.equal(decodedFrames(lateHarness.links.logs, 'controller').some(frame => frame.type === 'ACTION'), false);
  assert.equal(lateHarness.session.failureCode(), 'EXPIRED');
  assert.equal(await settled(() => lateHarness.stops() === 1), true);
});

test('worker_codes_map_to_closed_enum', async () => {
  // T13 m-8: free worker strings never leave browser.cjs as failure codes.
  const wrongOwner = await startHarness({ fake: { ownerId: 'different-owner' } });
  await assert.rejects(wrongOwner.session.perform('LOGIN_SESSION', login(), () => {}), { code: 'IDENTITY_MISMATCH', workerCode: 'OWNER_MISMATCH' });
  const api = controller();
  const closed = JSON.parse(fs.readFileSync(path.join(ROOT, 'contracts/schema.json'))).definitions.Failure.values;
  assert.equal(typeof api.WORKER_CODE_MAP, 'object');
  assert.equal(Object.isFrozen(api.WORKER_CODE_MAP), true);
  assert.equal(Object.getPrototypeOf(api.WORKER_CODE_MAP), null);
  for (const [code, mapped] of Object.entries(api.WORKER_CODE_MAP)) assert.ok(closed.includes(mapped), code + ' -> ' + mapped);
  for (const code of closed) assert.equal(api.WORKER_CODE_MAP[code], code);
  assert.deepEqual(Object.fromEntries(Object.entries(api.WORKER_CODE_MAP).filter(([code]) => !closed.includes(code))), {
    ACTION_DENIED: 'INVALID_FRAME', FRAME_DENIED: 'INVALID_FRAME', CHANNEL_DENIED: 'INVALID_FRAME', CHANNEL_EOF: 'TRANSPORT_LOST',
    AUTHORITY_LOST: 'ROLE_INVALID', BOOTSTRAP_REQUIRED: 'ROLE_INVALID', ACTIVATION_DENIED: 'ROLE_INVALID', HANDOFF_DENIED: 'ROLE_INVALID',
    NATIVE_EFFECT_FENCE_UNAVAILABLE: 'ROLE_INVALID', CONFIG_INVALID: 'IDENTITY_MISMATCH', RUNTIME_IDENTITY_MISMATCH: 'IDENTITY_MISMATCH',
    OWNER_MISMATCH: 'IDENTITY_MISMATCH', COOKIE_INVALID: 'SESSION_MISMATCH', SESSION_CHANGED: 'SESSION_MISMATCH',
    SESSION_INVALID: 'SESSION_MISMATCH', LOGIN_ALREADY_ATTEMPTED: 'REPLAY', CLEANUP_UNCERTAIN: 'CLEANUP_INCOMPLETE',
    FAMILY_UNREADABLE: 'ROLE_INVALID',
  });
  // Through the real session: an action error, the worker's terminal error and a startup error.
  for (const [workerCode, code] of [['OWNER_MISMATCH', 'IDENTITY_MISMATCH'], ['E_PLAYWRIGHT_SELECTOR', 'INTERNAL_FAILURE'],
    ['constructor', 'INTERNAL_FAILURE'], ['__proto__', 'INTERNAL_FAILURE'], ['route_denied', 'INTERNAL_FAILURE']]) {
    const h = await startHarness({ fake: workerCode === 'OWNER_MISMATCH' ? { ownerId: 'different-owner' } : { fillError: workerCode } });
    await assert.rejects(h.session.perform('LOGIN_SESSION', login(), () => {}), { code, workerCode });
    assert.equal(await settled(() => h.session.failureCode() !== null), true);
    assert.equal(h.session.failureCode(), code);
    await assert.rejects(h.session.close(), { code });
  }
  await assert.rejects(startHarness({ fake: { gotoError: 'E_NAVIGATION' } }), { code: 'INTERNAL_FAILURE', workerCode: 'E_NAVIGATION' });
});

test('worker_inner_cleanup_budget_starts_only_at_the_terminal_event', async () => {
  // P56 / P5 (C1, E7): a routine read of the worker's inner cleanup budget never allocates the shared end.
  const api=controller(),fake=fakePlaywright(),runId=crypto.randomBytes(16).toString('hex'),key='6'.repeat(64);
  const binding=compositionBinding(runId),identity={childId:'7'.repeat(32),pipeId:'8'.repeat(32)};
  const routeFixture=budgetFixture({runId,configIdentity:binding.configIdentity,assetPath:'/static/js/main.js',assetBody:Buffer.from('abc'),extraAssets:[INDEX_ASSET]});
  const bundle=receipts.createBrowserAssetBundle(routeFixture.release,routeFixture.assets,routeFixture.trust,routeFixture.releaseBytes,routeFixture.assetBytes);
  const configValue=receipts.inspectBrowserControllerConfig(receipts.createBrowserControllerConfig(routeFixture.release,routeFixture.assets,routeFixture.trust,bundle,
    {runtime:JSON.parse(JSON.stringify(api.RUNTIME_PINS)),paths:{...PATHS}},binding));
  const init=inheritedFrame({version:1,kind:'BROWSER_WORKER_INIT',binding,role:'BROWSER',...identity,channelKeyHex:key});
  const proof={proofDigest:'9'.repeat(64),generation:1,expiresAtMs:190,monotonicDeadlineMs:Number.MAX_SAFE_INTEGER-1},grantId='a'.repeat(32),commitId='b'.repeat(32);
  const prepare=browserBootstrapFrame(binding,key,1,'PREPARE',{grantId,...proof,browserConfig:configValue},identity);
  const queued=[init,prepare],waiters=[],outputFrames=[];
  const deliver=bytes=>{const waiter=waiters.shift();if(waiter)waiter(bytes);else queued.push(bytes);};
  const reader={read:async()=>queued.length?queued.shift():new Promise(resolve=>waiters.push(resolve)),drain:()=>queued.splice(0),close(){}};
  const fsBinding={
    promises:{stat:async()=>({})},
    writeSync(fd,bytes,start,length){const value=Buffer.from(bytes.subarray(start,start+length));
      if(value.toString('ascii')!=='WAITING\n'){const frame=JSON.parse(value.subarray(4).toString('ascii'));outputFrames.push(frame);
        if(frame.action==='PREPARED')setImmediate(()=>deliver(browserBootstrapFrame(binding,key,2,'COMMIT',{grantId,reservationId:frame.payload.reservationId,commitId,generation:1},identity)));
        if(frame.action==='REFRESH')setImmediate(()=>deliver(browserBootstrapFrame(binding,key,3,'CURRENT',{requestSequence:frame.sequence,grantId,reservationId:frame.payload.reservationId,commitId,generation:1,...proof,
          eventCheckpoint:{binding,generation:1,sequence:1,sourceIdentity:'c'.repeat(32),lostCount:0}},identity)));
      }return length;},
    closeSync(){},
    readlinkSync(target){const fd=target.split('/').pop();return fd==='3'?'pipe:[3]':fd==='4'?'pipe:[4]':'/dev/null';},
    opendirSync(){const names=['0','1','2','3','4'];return {readSync:()=>names.length?{name:names.shift()}:null,closeSync(){}};},
    readFileSync(target){if(target==='/proc/self/status')return statusText();
      if(/^\/proc\/net\/(unix|tcp6?|udp6?)$/.test(target))return NET_TABLES[target.slice(10)];
      if(target==='/proc/net/dev')return 'Inter-| Receive | Transmit\n face |bytes\n lo: 0\n';
      if(target==='/proc/self/mountinfo')return '36 25 0:32 / / rw,nosuid - tmpfs tmpfs rw\n';throw new Error('unexpected read '+target);},
  };
  // The worker's inner budget runs on the host monotonic clock, so the injected launch clock uses it too.
  const monotonic=()=>Number(process.hrtime.bigint()/1000000n);
  let budget;const seen=[];
  const workerAPI=worker({chromium:fake.chromium},receipts,async(...args)=>{
    budget=args[3];seen.push(['bind',budget.deadline]);
    let routine;try{routine=budget.remaining();}catch(error){routine=error.code;}
    seen.push(['routine-remaining',routine,budget.deadline]);
    const real=await roles.bindBrowserWorkerChannel(...args);
    return Object.freeze({
      async prepare(record){const value=await real.prepare(record);seen.push(['prepared',budget.deadline]);return value;},
      inspectPreparedBrowserConfig:value=>real.inspectPreparedBrowserConfig(value),
      async commitFixedBrowserLaunch(...commit){seen.push(['commit',budget.deadline]);return real.commitFixedBrowserLaunch(...commit);},
    });
  },{process});
  const before=monotonic();
  assert.equal(await workerAPI.inheritedMain(['--inherited'],{fs:fsBinding,reader,clock:{sample:()=>[160,monotonic()]},platform:'linux',arch:'arm64',uid:10002}),1);
  const after=monotonic();
  assert.deepEqual(seen,[['bind',null],['routine-remaining','CLEANUP_NOT_STARTED',null],['prepared',null],['commit',null]]);
  assert.equal(fake.calls.launch.length,0);
  assert.equal(outputFrames.some(frame=>frame.action==='FAILED'),true,JSON.stringify(outputFrames));
  // The native-fence denial is the first terminal event: it started the one 60000 ms end, once.
  assert.ok(Number.isSafeInteger(budget.deadline));
  assert.ok(budget.deadline>=before+60000&&budget.deadline<=after+60000,String(budget.deadline));
  const left=budget.remaining();assert.ok(left>0&&left<=60000,String(left));
  const end=budget.deadline;budget.startTerminal();assert.equal(budget.deadline,end);
});

// ---- Task 15 fix round 1: P69 (exact Chromium accept values) and P70 (redirects are terminal) ----

test('chromium_accept_values_admit_navigation_and_stylesheet_exactly', async () => {
  // P69 / E1: the /login navigation is admitted with each realistic navigation accept value.
  for (const navigationAccept of [NAVIGATION_ACCEPT, NAVIGATION_ACCEPT_NO_SXG]) {
    const h = await startHarness({ phase: 'PREFLIGHT', fake: { initialRoute: true, navigationAccept } });
    assert.equal(h.fake.calls.initialRouteDisposition, 'CONTINUE', navigationAccept);
    const route = decodedFrames(h.links.logs, 'worker').find(frame => frame.type === 'ROUTE');
    assert.deepEqual(route.payload.headers, [['accept', navigationAccept]]);
    assert.equal(h.session.failureCode(), null);
    await closeHarness(h);
  }
  // The CSS bundle (a signed manifest asset) is admitted with the stylesheet accept value.
  const css = await startHarness({ cssAsset: true });
  assert.deepEqual(css.assetProofs.map(row => row.entry.path).sort(), ['/index.html', '/static/css/main.css', '/static/js/main.js']);
  const dispositions = [];
  const sendCss = accept => css.fake.calls.routeHandler({
    request: () => ({ method: () => 'GET', url: () => FRONTEND + CSS_ASSET.path, postDataBuffer: () => null,
      headers: () => ({ accept, referer: FRONTEND + '/login', 'user-agent': 'Chromium', 'sec-fetch-site': 'same-origin',
        'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'style', 'sec-ch-ua': '"Chromium";v="145"', 'sec-ch-ua-mobile': '?0', 'sec-ch-ua-platform': '"Linux"' }) }),
    continue: async () => { dispositions.push('CONTINUE'); }, abort: async () => { dispositions.push('ABORT'); },
  });
  await sendCss(STYLESHEET_ACCEPT);
  assert.deepEqual(dispositions, ['CONTINUE']);
  assert.equal(css.decisions.at(-1).routeId, 'frontend-asset:' + CSS_ASSET.path);
  assert.equal(css.session.failureCode(), null);
  await closeHarness(css);
  // Exact match only: near misses (q-value, spacing, case, order, a prefix) are denied and latch.
  for (const accept of ['text/css,*/*;q=0.2', 'text/css, */*;q=0.1', 'TEXT/CSS,*/*;q=0.1', '*/*;q=0.1,text/css', 'text/css',
    'text/html,application/xhtml+xml', 'application/json,text/plain,*/*']) {
    const h = await startHarness({ cssAsset: true });
    let disposition;
    await h.fake.calls.routeHandler({
      request: () => ({ method: () => 'GET', url: () => FRONTEND + CSS_ASSET.path, headers: () => ({ accept }), postDataBuffer: () => null }),
      continue: async () => { disposition = 'CONTINUE'; }, abort: async () => { disposition = 'ABORT'; },
    });
    assert.equal(disposition, 'ABORT', accept);
    assert.equal(await settled(() => h.session.failureCode() !== null), true, accept);
    assert.equal(h.session.failureCode(), 'ROUTE_DENIED', accept);
  }
});

test('redirects_latch_route_denied', async () => {
  // P70 / E3: redirect hops never pass through the route handler, so any redirect is terminal ROUTE_DENIED.
  const cases = [
    ['307 on POST /api/login', h => h.fake.contextHandlers.response({ url: () => BACKEND + '/api/login', status: () => 307,
      request: () => ({ method: () => 'POST' }), headers: () => ({ location: BACKEND + '/api/other' }), body: async () => Buffer.alloc(0) })],
    ['302 on GET /api/me', h => h.fake.contextHandlers.response({ url: () => BACKEND + '/api/me', status: () => 302,
      request: () => ({ method: () => 'GET' }), headers: () => ({ location: BACKEND + '/api/other' }), body: async () => Buffer.alloc(0) })],
    ['300 on a frontend asset', h => h.fake.contextHandlers.response({ url: () => FRONTEND + '/static/js/main.js', status: () => 300,
      headers: () => ({ 'content-type': 'application/javascript' }), body: async () => Buffer.from('abc') })],
    ['redirected request event', h => h.fake.contextHandlers.request({ url: () => BACKEND + '/api/other', method: () => 'POST',
      redirectedFrom: () => ({ url: () => BACKEND + '/api/login' }) })],
    ['redirected request reaching the route handler', h => h.fake.calls.routeHandler({
      request: () => ({ method: () => 'GET', url: () => BACKEND + '/api/me', headers: () => ({ accept: 'application/json' }), postDataBuffer: () => null,
        redirectedFrom: () => ({ url: () => BACKEND + '/api/old' }) }),
      continue: async () => assert.fail('a redirected request was continued'), abort: async () => {} })],
  ];
  for (const [name, redirect] of cases) {
    const h = await startHarness();
    await h.session.perform('LOGIN_SESSION', login(), () => {});
    await redirect(h);
    assert.equal(await settled(() => h.session.failureCode() !== null), true, name);
    assert.equal(h.session.failureCode(), 'ROUTE_DENIED', name);
    const sent = decodedFrames(h.links.logs, 'controller').filter(frame => frame.type === 'ACTION').length;
    await assert.rejects(h.session.perform('OBSERVE_VIEW', { phase: 'OBSERVE_BEFORE_RESTART', view: 'ROBO' }), { code: 'ROUTE_DENIED' }, name);
    assert.equal(decodedFrames(h.links.logs, 'controller').filter(frame => frame.type === 'ACTION').length, sent, name);
    await assert.rejects(h.session.close(), { code: 'ROUTE_DENIED' }, name);
    assert.deepEqual({ ...(await h.workerResult) }, { status: 'FAILED', code: 'ROUTE_DENIED' }, name);
    assert.equal(h.fake.calls.browserCloses, 1, name);
  }
  // A redirected first navigation never reaches READY.
  const observed = {};
  await assert.rejects(startHarness({ fake: { documentStatus: 302 }, observed }), { code: 'ROUTE_DENIED' });
  assert.equal(decodedFrames(observed.links.logs, 'worker').some(frame => ['ASSETS', 'READY'].includes(frame.type)), false);
  // Non-redirect statuses (including the pre-auth 401 and a 404) and plain requests do not latch.
  const h = await startHarness();
  for (const status of [200, 204, 401, 404]) await h.fake.contextHandlers.response({ url: () => BACKEND + '/api/me', status: () => status,
    request: () => ({ method: () => 'GET' }), headers: () => ({}), body: async () => Buffer.alloc(0) });
  await h.fake.contextHandlers.request({ url: () => BACKEND + '/api/me', method: () => 'GET', redirectedFrom: () => null });
  for (let turn = 0; turn < 20; turn++) await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.session.failureCode(), null);
  assert.equal(h.session.inspectResult(await h.session.perform('LOGIN_SESSION', login(), () => {})).kind, 'SESSION_BOUND');
  await closeHarness(h);
});

// ---- Task 16: browser provenance (T13 I-8), descriptor inventory (I-6, m-1, m-7) and unbound checks (I-10) ----

const CANARY = 'REVIEW-CANARY-PASSWORD';
test('forged_role_port_cannot_open_session', async () => {
  // Review D4: a duck-typed role port with an otherwise valid-looking pipe and grant.
  const api = controller();
  const cfg = trustedConfig(api), projected = receipts.inspectBrowserControllerConfig(cfg), runId = projected.runBinding.runId;
  const proofs = projected.assetEntries.map(entry => ({ entryId: 'frontend-asset:' + entry.path, hash: entry.hash, sizeMatch: true, hashMatch: true, mimeMatch: true }));
  const inbound = [inheritedFrame({ version: 1, runId, sequence: 1, type: 'ASSETS', payload: { proofs } }),
    inheritedFrame({ version: 1, runId, sequence: 2, type: 'READY', payload: { status: 'READY' } })];
  const written = [];
  const pipe = { audit: () => ({ version: 1, kind: 'TASK13_BROWSER_APPLICATION', runId, maxFrameBytes: 16384 }),
    async read() { return inbound.length ? inbound.shift() : new Promise(() => {}); }, async write(bytes) { written.push(Buffer.from(bytes)); } };
  let activations = 0, rejection = null, session = null;
  const rolePort = { kind: 'BROWSER', async activateOnce() { activations++;
    return { privatePipe: pipe, cleanupRemaining: () => 1000, async stopOwned() { return { status: 'STOPPED', runId }; } }; } };
  try { session = await api.openBrowser(cfg, { rolePort, grant: Object.freeze({}), admissionPort: Object.freeze({}), clock: Object.freeze({ sample: () => [160, 1000] }) }); }
  catch (error) { rejection = error; }
  if (session) session.perform('LOGIN_SESSION', { ownerId: 'owner-id', username: 'synthetic-owner', password: CANARY }, () => {}).catch(() => {});
  for (let turn = 0; turn < 5; turn++) await new Promise(resolve => setImmediate(resolve));
  assert.equal(rejection?.code, 'BOOTSTRAP_REQUIRED');
  assert.equal(activations, 0);
  assert.equal(Buffer.concat(written).toString('ascii').includes(CANARY), false);
  assert.equal(api.isBrowserSession(session), false);

  // A real adopted role port whose pipe was never adopted as an application pipe: the
  // handoff carried no audit, and one is attached afterwards. The pipe brand refuses it.
  const unadopted = {};
  const runId2 = crypto.randomBytes(16).toString('hex');
  const cfg2 = trustedConfig(api, { runId: runId2 }), entries2 = receipts.inspectBrowserControllerConfig(cfg2).assetEntries;
  const inbound2 = [inheritedFrame({ version: 1, runId: runId2, sequence: 1, type: 'ASSETS', payload: { proofs: entries2.map(entry => ({
    entryId: 'frontend-asset:' + entry.path, hash: entry.hash, sizeMatch: true, hashMatch: true, mimeMatch: true })) } }),
  inheritedFrame({ version: 1, runId: runId2, sequence: 2, type: 'READY', payload: { status: 'READY' } })];
  const written2 = [];
  Object.assign(unadopted, { async read() { return inbound2.length ? inbound2.shift() : new Promise(() => {}); }, async write(bytes) { written2.push(Buffer.from(bytes)); } });
  const handoff = Object.freeze({}), child = Object.freeze({}), grant = Object.freeze({});
  let waiting = true, stops = 0;
  const authority = {
    inspectHandoff: value => value === handoff ? { kind: 'BROWSER', runId: runId2, uid: 10002, child, privatePipe: unadopted, waiting, confined: true } : null,
    inspectGrant: value => value === grant ? { kind: 'BROWSER', runId: runId2, child, purpose: 'CONFINEMENT_PROVED', session: null, remainingMs: 60000 } : null,
    async activate() { waiting = false; }, async stopOwned() { stops++; return { status: 'STOPPED', runId: runId2, child }; },
    async waitExit() { return { status: 'EXITED', runId: runId2, child }; }, async inspectFamily(owned, point) { return cleanFamily(point); },
  };
  roles.bindRoleBootstrap(authority, runId2).audit(handoff);
  const adopted = roles.adoptRole('BROWSER', handoff);
  unadopted.audit = () => ({ version: 1, kind: 'TASK13_BROWSER_APPLICATION', runId: runId2, maxFrameBytes: 16384 });
  let second = null, secondRejection = null;
  try { second = await api.openBrowser(cfg2, { rolePort: adopted, grant, admissionPort: Object.freeze({}), clock: Object.freeze({ sample: () => [160, 1000] }) }); }
  catch (error) { secondRejection = error; }
  if (second) second.perform('LOGIN_SESSION', { ownerId: 'owner-id', username: 'synthetic-owner', password: CANARY }, () => {}).catch(() => {});
  for (let turn = 0; turn < 5; turn++) await new Promise(resolve => setImmediate(resolve));
  assert.equal(secondRejection?.code, 'ROLE_INVALID');
  assert.equal(stops, 1);
  assert.equal(Buffer.concat(written2).toString('ascii').includes(CANARY), false);
  // An adopted port of another role (VERIFIER) is refused before it is activated.
  const verifierRun = crypto.randomBytes(16).toString('hex'), verifierHandoff = Object.freeze({}), verifierChild = Object.freeze({}), verifierPipe = Object.freeze({});
  let verifierCalls = 0;
  roles.bindRoleBootstrap({
    inspectHandoff: value => value === verifierHandoff ? { kind: 'VERIFIER', runId: verifierRun, uid: 10003, child: verifierChild, privatePipe: verifierPipe, waiting: true, confined: true } : null,
    inspectGrant() { verifierCalls++; return null; }, async activate() { verifierCalls++; },
    async stopOwned() { verifierCalls++; return { status: 'STOPPED', runId: verifierRun, child: verifierChild }; },
    async waitExit() { verifierCalls++; return { status: 'EXITED', runId: verifierRun, child: verifierChild }; },
    async inspectFamily() { verifierCalls++; return null; },
  }, verifierRun).audit(verifierHandoff);
  const verifierPort = roles.adoptRole('VERIFIER', verifierHandoff);
  assert.equal(roles.inspectAdoptedRolePort(verifierPort), true);
  await assert.rejects(api.openBrowser(trustedConfig(api, { runId: verifierRun }), { rolePort: verifierPort, grant: Object.freeze({}),
    admissionPort: Object.freeze({}), clock: Object.freeze({ sample: () => [160, 1000] }) }), { code: 'BOOTSTRAP_REQUIRED' });
  assert.equal(verifierCalls, 0);
  // Control: the same adoption path with a branded pipe opens a branded session.
  const control = await scriptedSession();
  assert.equal(api.isBrowserSession(control.session), true);
  assert.equal(api.isBrowserSession({ ...control.session }), false);
  assert.equal(api.isBrowserSession(Object.create(control.session)), false);
  await control.session.close();
});

test('legacy_confinement_boolean_branch_removed', async () => {
  // T13 I-8 / P28: the self-reported confinement booleans and the HMAC frame path are gone from browser.cjs.
  const source = fs.readFileSync(CONTROLLER, 'utf8');
  for (const legacy of ['channelKeyHex', 'createHmac', 'timingSafeEqual', 'filterInherited', 'noNewPrivs', 'vsockFds', 'consoleFds', 'acceptance:browser:v1'])
    assert.equal(source.includes(legacy), false, legacy);
  // An adopted pipe that later reports the legacy confinement form (and MACs its frames the
  // legacy way) is refused before any frame is read or written.
  let audits = 0;
  const legacyRun = crypto.randomBytes(16).toString('hex');
  const legacy = { version: 1, runId: legacyRun, channelKeyHex: KEY, uid: 10002, noNewPrivs: true, capabilities: 'EMPTY', filterInherited: true,
    procScope: 'BROWSER_FAMILY_ONLY', consoleFds: 0, vsockFds: 0, unexpectedFds: 0, networkDeviceCount: 0, maxFrameBytes: 16384,
    tmpfsPaths: ['/dev/shm', PATHS.cache, PATHS.profile, PATHS.support] };
  const scripted = scriptedBrowser({ runId: legacyRun, legacyMac: KEY,
    controllerAudit: () => ++audits === 1 ? { version: 1, kind: 'TASK13_BROWSER_APPLICATION', runId: legacyRun, maxFrameBytes: 16384 } : legacy });
  const outcome = await within(scripted.opened, 2000);
  assert.equal(outcome, 'REJECTED:ROLE_INVALID');
  assert.equal(scripted.stops(), 1);
  assert.equal(scripted.written(), '');
});

test('vsock_socket_unattributable_fails_inventory', async () => {
  // T13 I-6: a socket is attributed only from /proc/net/{unix,tcp,tcp6,udp,udp6}; vsock has no table.
  // Task 16c (P79): the worker's own startup self-check. A Chromium child's unattributed socket is the
  // bootstrap's check (confinement_test test_browser_family_forbidden_descriptors_fail).
  const readers = nativeReaders();
  const families = readers.socketInodeFamilies(fakeProc());
  assert.deepEqual(Object.fromEntries([...families.entries()]), { ...SOCKET_INODES });
  const known = new Map(Object.entries(SOCKET_INODES));
  for (const [link, kind] of [['socket:[41001]', 'UNIX'], ['socket:[41002]', 'UNIX'], ['socket:[41003]', 'TCP'], ['socket:[41004]', 'TCP'],
    ['socket:[41005]', 'UDP'], ['socket:[99999]', 'UNKNOWN_SOCKET'], ['socket:[0]', 'UNKNOWN_SOCKET'], ['socket:', 'UNKNOWN_SOCKET'],
    ['socket:[41001] ', 'UNKNOWN_SOCKET'], ['pipe:[41001]', 'PIPE'], ['/dev/null', 'NULL'], ['anon_inode:[eventpoll]', 'OTHER']])
    assert.equal(readers.classifyDescriptor(link, known), kind, link);
  assert.equal(readers.classifyDescriptor('socket:[41001]', new Map()), 'UNKNOWN_SOCKET');
  assert.equal(readers.classifyDescriptor('socket:[41001]', undefined), 'UNKNOWN_SOCKET');
  // A vsock descriptor (inode 99999 is in no table) fails the worker's own audit.
  const self = selfProcesses(); self.self.fds[6] = 'socket:[99999]';
  assert.deepEqual(plainCopy(readers.forbiddenDescriptorCounts(fakeProc(self))), { consoleFds: 0, unknownSocketFds: 1, unreadableFds: 0, unexpectedFds: 0 });
  const observed = {};
  await assert.rejects(startHarness({ observed, audit: readers.nativeTopology(fakeProc(self), SELF_INIT) }), { code: 'ACTIVATION_DENIED' });
  assert.deepEqual({ ...(await observed.workerResult) }, { status: 'FAILED', code: 'ROLE_INVALID' });
  // Control: the clean worker view opens a session.
  const h = await startHarness({ audit: readers.nativeTopology(fakeProc(selfProcesses()), SELF_INIT) });
  await closeHarness(h);
});

test('hvc0_vport_console_descriptors_fail', async () => {
  // T13 I-6: the virtio console (console=hvc0), virtio ports and every tty are consoles.
  // Task 16c (P79): the worker's own startup self-check. A Chromium child's console is the bootstrap's
  // check, by device number rather than path (P74; confinement_test test_browser_family_forbidden_descriptors_fail).
  const readers = nativeReaders(), known = new Map(Object.entries(SOCKET_INODES));
  for (const link of ['/dev/hvc0', '/dev/hvc1', '/dev/vport0p1', '/dev/vport1p2', '/dev/console', '/dev/tty', '/dev/tty1', '/dev/ttyAMA0',
    '/dev/ttyS0', '/dev/pts/0', '/dev/pts/12', '/dev/pts/3 (deleted)'])
    assert.equal(readers.classifyDescriptor(link, known), 'CONSOLE', link);
  for (const [link, kind] of [['/dev/null', 'NULL'], ['/dev/urandom', 'OTHER'], ['/dev/shm/.org.chromium.Chromium.x', 'OTHER'], ['/dev/ptmx', 'OTHER']])
    assert.equal(readers.classifyDescriptor(link, known), kind, link);
  for (const link of ['/dev/hvc0', '/dev/vport0p1', '/dev/console', '/dev/pts/0']) {
    const self = selfProcesses(); self.self.fds[2] = link;
    assert.deepEqual(plainCopy(readers.forbiddenDescriptorCounts(fakeProc(self))),
      { consoleFds: 1, unknownSocketFds: 0, unreadableFds: 0, unexpectedFds: 0 }, link);
    const observed = {};
    await assert.rejects(startHarness({ observed, audit: readers.nativeTopology(fakeProc(self), SELF_INIT) }), { code: 'ACTIVATION_DENIED' }, link);
    assert.deepEqual({ ...(await observed.workerResult) }, { status: 'FAILED', code: 'ROLE_INVALID' }, link);
  }
});

test('unreadable_descriptor_fails', async () => {
  // T13 I-6 / m-7: a readlink error is UNREADABLE. Task 16c (P79, P77): the worker's own startup
  // self-check only; an unreadable family member is the bootstrap's terminal FAMILY_UNREADABLE
  // (confinement_test test_browser_family_non_transient_errors_fail_without_retry).
  const readers = nativeReaders();
  for (const link of [null, undefined, '', procError('EACCES', 'x')]) assert.equal(readers.classifyDescriptor(link, new Map()), 'UNREADABLE', String(link));
  const unreadable = selfProcesses(); unreadable.self.fds[8] = procError('EACCES', '/proc/self/fd/8');
  assert.deepEqual(plainCopy(readers.forbiddenDescriptorCounts(fakeProc(unreadable))), { consoleFds: 0, unknownSocketFds: 0, unreadableFds: 1, unexpectedFds: 0 });
  // The worker's own unreadable descriptor, descriptor directory, status or socket table fails its own audit.
  for (const [name, processes, net] of [
    ['unreadable descriptor', unreadable],
    ['unreadable descriptor directory', selfProcesses({ fds: procError('EACCES', '/proc/self/fd') })],
    ['unreadable socket table', selfProcesses(), { udp6: procError('EACCES', '/proc/net/udp6') }],
    ['malformed socket table', selfProcesses(), { unix: 'Num RefCount Inode\n0000000000000000: 00000002 41001\n' }],
    ['reordered table header', selfProcesses(), { unix: NET_TABLES.unix.replace('St Inode Path', 'Inode St Path') }],
    ['inode in two families', selfProcesses(), { udp6: NET_TABLES.udp6 +
      '  102: 00000000000000000000000001000000:D433 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 10002        0 41003 2 0000000000000000 0\n' }],
  ]) {
    let audit = null;
    try { audit = readers.nativeTopology(fakeProc(processes, net), SELF_INIT); } catch (cause) { assert.equal(cause.code, 'FAMILY_UNREADABLE', name); continue; }
    const observed = {};
    await assert.rejects(startHarness({ observed, audit }), { code: 'ACTIVATION_DENIED' }, name);
    assert.deepEqual({ ...(await observed.workerResult) }, { status: 'FAILED', code: 'ROLE_INVALID' }, name);
  }
});

test('native_readers_parse_fake_proc', () => {
  // T13 I-6: forbiddenDescriptorCounts and procStatus run against a fake /proc in the 6.8 formats.
  // Task 16c (P79): on the worker's own /proc/self only; inspectNativeFamily is removed.
  const readers = nativeReaders();
  assert.equal(Object.hasOwn(readers, 'inspectNativeFamily'), false);
  const status = { uids: [10002, 10002, 10002, 10002], gids: [10002, 10002, 10002, 10002], noNewPrivs: true, seccomp: 2, capabilities: 'EMPTY' };
  const clean = { consoleFds: 0, unknownSocketFds: 0, unreadableFds: 0, unexpectedFds: 0 };
  const leaked = selfProcesses(); Object.assign(leaked.self.fds, { 14: '/dev/hvc0', 15: 'socket:[88888]', 16: procError('EACCES', '/proc/self/fd/16') });
  assert.deepEqual(plainCopy(readers.forbiddenDescriptorCounts(fakeProc(leaked))),
    { consoleFds: 1, unknownSocketFds: 1, unreadableFds: 1, unexpectedFds: 0 });
  // The listing stays open while each descriptor is read, so the reader's own listing descriptor resolves.
  assert.deepEqual(plainCopy(readers.forbiddenDescriptorCounts(fakeProc())), clean);
  // procStatus reads all four Uid and Gid fields and both seccomp rows.
  assert.deepEqual(plainCopy(readers.procStatus(fakeProc(selfProcesses({ status: statusText({ Uid: '10002\t0\t10002\t10002', Seccomp_filters: '4' }) })))),
    { ...status, uids: [10002, 0, 10002, 10002], seccompFilters: 4 });
  // The worker's own view. Fix round 1 (P28): the composition channel key is not copied into it.
  const self = plainCopy(readers.nativeTopology(fakeProc(selfProcesses()), SELF_INIT));
  assert.deepEqual(self, { version: 1, runId: RUN, maxFrameBytes: 16384, ...status, seccompFilters: 1,
    procScope: 'BROWSER_FAMILY_ONLY', ...clean, networkDeviceCount: 0, tmpfsPaths: ['/dev/shm', PATHS.cache, PATHS.profile, PATHS.support] });
});

test('route_evidence_claim_refuses_mac_frame_form', async () => {
  // Fix round 1 (P28): the MAC'd frame form is gone, so a ROUTE frame carrying a `mac` key is not route evidence.
  const scripted = await scriptedSession();
  const payload = { runId: scripted.runId, requestId: 'browser-1', sequence: 1, method: 'GET', url: BACKEND + '/api/me',
    headers: [['accept', 'application/json']], byteLength: 0, schema: 'ABSENT' };
  const bare = { version: 1, runId: scripted.runId, sequence: 1, type: 'ROUTE', payload };
  assert.equal(roles.inspectBrowserRequestEvidence(roles.claimBrowserRequestEvidence(scripted.links.controller, inheritedFrame(bare), payload)).requestId, 'browser-1');
  assert.throws(() => roles.claimBrowserRequestEvidence(scripted.links.controller, inheritedFrame({ ...bare, mac: 'a'.repeat(64) }), payload), { code: 'IDENTITY_MISMATCH' });
  await scripted.session.close();
});

const STATUS_VARIANTS = Object.freeze([
  ['Seccomp 0', { Seccomp: '0' }], ['Seccomp 1 (strict)', { Seccomp: '1' }], ['Seccomp 3', { Seccomp: '3' }], ['Seccomp row absent', { Seccomp: null }],
  ['Seccomp 02', { Seccomp: '02' }], ['Seccomp_filters 0', { Seccomp_filters: '0' }], ['Seccomp_filters row absent', { Seccomp_filters: null }],
  ['Seccomp_filters -1', { Seccomp_filters: '-1' }], ['NoNewPrivs 0', { NoNewPrivs: '0' }],
  ...[0, 1, 2, 3].map(index => ['Uid field ' + index, { Uid: ROLE_IDS.map((id, at) => at === index ? 0 : id).join('\t') }]),
  ...[0, 1, 2, 3].map(index => ['Gid field ' + index, { Gid: ROLE_IDS.map((id, at) => at === index ? 10003 : id).join('\t') }]),
  ['Uid three fields', { Uid: '10002\t10002\t10002' }], ['Gid five fields', { Gid: '10002\t10002\t10002\t10002\t10002' }],
  ['Uid row absent', { Uid: null }], ['Gid row absent', { Gid: null }],
]);

test('seccomp_status_requires_mode_2_filters_and_all_uids', async () => {
  // T13 m-1 (Option A m3): Seccomp exactly 2, Seccomp_filters >= 1, all four Uid and all four Gid fields 10002.
  // Task 16c (P79): the worker itself; each Chromium child's rows are the bootstrap's check
  // (confinement_test test_browser_family_status_rules).
  const readers = nativeReaders();
  for (const [name, change] of STATUS_VARIANTS) {
    const observed = {};
    await assert.rejects(startHarness({ observed, audit: readers.nativeTopology(fakeProc(selfProcesses({ status: statusText(change) })), SELF_INIT) }),
      { code: 'ACTIVATION_DENIED' }, 'self ' + name);
    assert.deepEqual({ ...(await observed.workerResult) }, { status: 'FAILED', code: 'ROLE_INVALID' }, 'self ' + name);
  }
  // Control: a deeper filter stack is accepted.
  await closeHarness(await startHarness({ audit: readers.nativeTopology(fakeProc(selfProcesses({ status: statusText({ Seccomp_filters: '2' }) })), SELF_INIT) }));
});

test('native_status_seccomp_checked', async () => {
  // I-10 M2: the native status check reads the seccomp mode, not only NoNewPrivs. Task 16c (P79): the worker itself.
  const readers = nativeReaders();
  const observed = {};
  await assert.rejects(startHarness({ observed, audit: readers.nativeTopology(fakeProc(selfProcesses({ status: statusText({ Seccomp: '0', Seccomp_filters: '0' }) })), SELF_INIT) }),
    { code: 'ACTIVATION_DENIED' });
  assert.deepEqual({ ...(await observed.workerResult) }, { status: 'FAILED', code: 'ROLE_INVALID' });
  await closeHarness(await startHarness({ audit: readers.nativeTopology(fakeProc(selfProcesses()), SELF_INIT) }));
});

test('controller_asset_proof_validation_bound', async () => {
  // I-10 M7: the controller checks the worker's asset proofs itself.
  const good = await scriptedSession({ extraAssets: [INDEX_ASSET] });
  await good.session.close();
  const first = (proofs, change) => [{ ...proofs[0], ...change }, ...proofs.slice(1)];
  for (const [name, change, code] of [
    ['wrong hash', proofs => first(proofs, { hash: 'f'.repeat(64) }), 'OBSERVATION_FAILED'],
    ['hash mismatch', proofs => first(proofs, { hashMatch: false }), 'OBSERVATION_FAILED'],
    ['size mismatch', proofs => first(proofs, { sizeMatch: false }), 'OBSERVATION_FAILED'],
    ['mime mismatch', proofs => first(proofs, { mimeMatch: false }), 'OBSERVATION_FAILED'],
    ['unknown entry', proofs => first(proofs, { entryId: 'frontend-asset:/static/js/other.js' }), 'OBSERVATION_FAILED'],
    ['duplicate entry', proofs => [proofs[0], proofs[0]], 'OBSERVATION_FAILED'],
    ['missing proof', proofs => proofs.slice(1), 'OBSERVATION_FAILED'],
    ['no proofs', () => [], 'OBSERVATION_FAILED'],
    ['extra proof key', proofs => first(proofs, { extra: true }), 'FRAME_DENIED'],
  ]) {
    const scripted = scriptedBrowser({ extraAssets: [INDEX_ASSET], proofs: change });
    assert.equal(await within(scripted.opened, 2000), 'REJECTED:' + code, name);
    assert.equal(scripted.stops(), 1, name);
    assert.equal(scripted.actions().length, 0, name);
  }
});

test('controller_discards_password_reference_after_filled', async () => {
  // I-10 M18: at FILLED the controller blanks and drops the caller's password reference, before any result.
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const scripted = await scriptedSession({ hooks: { beforeBound: () => gate } });
  const payload = login();
  let filled = 0;
  const pending = scripted.session.perform('LOGIN_SESSION', payload, () => { filled++; });
  assert.equal(await settled(() => filled === 1), true);
  assert.equal(payload.password, '');
  release();
  assert.equal(scripted.session.inspectResult(await pending).kind, 'SESSION_BOUND');
  await scripted.session.close();
});

test('controller_run_binding_checked', async () => {
  // I-10 M23: an adopted pipe for a different run than the controller config is refused.
  const scripted = scriptedBrowser({ pipeRunId: crypto.randomBytes(16).toString('hex') });
  assert.equal(await within(scripted.opened, 2000), 'REJECTED:ROLE_INVALID');
  assert.equal(scripted.stops(), 1);
  assert.equal(scripted.written(), '');
});

test('duplicate_session_cookie_rejected', async () => {
  // I-10 M17: exactly one daytrader_session cookie; two, or none, fail.
  for (const fake of [{ duplicateCookie: true }, { cookie: { name: 'other_session' } }]) {
    const h = await startHarness({ fake });
    await assert.rejects(h.session.perform('LOGIN_SESSION', login(), () => {}), { code: 'SESSION_MISMATCH', workerCode: 'COOKIE_INVALID' }, JSON.stringify(fake));
  }
});

test('owner_username_checked', async () => {
  // I-10 M4: /api/me must name the expected owner username as well as the id.
  const h = await startHarness({ fake: { ownerUsername: 'different-username' } });
  await assert.rejects(h.session.perform('LOGIN_SESSION', login(), () => {}), { code: 'IDENTITY_MISMATCH', workerCode: 'OWNER_MISMATCH' });
});

test('robo_paper_health_connected_required', async () => {
  // I-10 M20: ROBO requires the PAPER health `connected` flag.
  const health = { mongo: { connected: true, status: 'connected' },
    alpaca: { paper: { connected: false, error: null, tradingBlocked: false, accountStatus: 'ACTIVE', buyingPower: 100 } },
    scheduler: { phase1WorkerEnabled: false } };
  const h = await startHarness({ fake: { observationBodies: { '/api/robotrader/health': health } } });
  await h.session.perform('LOGIN_SESSION', login(), () => {}); await ready(h.session);
  await assert.rejects(h.session.perform('OBSERVE_VIEW', { phase: 'OBSERVE_BEFORE_RESTART', view: 'ROBO' }), { code: 'OBSERVATION_FAILED' });
});

test('alert_role_error_state_fails', async () => {
  // I-10 M25: a visible role=alert error state fails the view. Task 17 (T13 I-9): `noError` is now the
  // worker's measured alert/status DOM check, so the worker reports it and the observation layer
  // refuses it (observation.test.cjs measured_no_error_refused_by_observation).
  const h = await startHarness({ fake: { alertCount: 1 } });
  await h.session.perform('LOGIN_SESSION', login(), () => {}); await ready(h.session);
  const result = await h.session.perform('OBSERVE_VIEW', { phase: 'OBSERVE_BEFORE_RESTART', view: 'PORTFOLIO' });
  assert.equal(h.session.inspectResult(result).noError, false);
  // A role=status element alone is measured as an error state too.
  const status = await startHarness({ fake: { statusCount: 1 } });
  await status.session.perform('LOGIN_SESSION', login(), () => {}); await ready(status.session);
  assert.equal(status.session.inspectResult(await status.session.perform('OBSERVE_VIEW', { phase: 'OBSERVE_BEFORE_RESTART', view: 'PORTFOLIO' })).noError, false);
  // Control: no alert and no status element.
  const clean = await startHarness();
  await clean.session.perform('LOGIN_SESSION', login(), () => {}); await ready(clean.session);
  assert.equal(clean.session.inspectResult(await clean.session.perform('OBSERVE_VIEW', { phase: 'OBSERVE_BEFORE_RESTART', view: 'PORTFOLIO' })).noError, true);
  await closeHarness(clean);
});

test('popup_route_check_bound_with_policy_allowed_path', async () => {
  // I-10 M11: a popup's request is aborted in the worker even for a path the policy allows (GET /api/me).
  const h = await startHarness();
  const popup = { close: async () => {} };
  await h.fake.contextHandlers.page(popup);
  const me = page => ({ method: () => 'GET', url: () => BACKEND + '/api/me', headers: () => ({ accept: 'application/json', origin: FRONTEND }),
    postDataBuffer: () => null, frame: () => ({ page: () => page }) });
  const route = async page => { let disposition; await h.fake.calls.routeHandler({ request: () => me(page),
    continue: async () => { disposition = 'CONTINUE'; }, abort: async () => { disposition = 'ABORT'; } }); return disposition; };
  assert.equal(await route(popup), 'ABORT');
  assert.equal(decodedFrames(h.links.logs, 'worker').filter(frame => frame.type === 'ROUTE').length, 0);
  assert.equal(h.decisions.length, 0);
  // Control: the same request from the primary page is admitted by the policy.
  assert.equal(await route(h.fake.page), 'CONTINUE');
  assert.equal(decodedFrames(h.links.logs, 'worker').filter(frame => frame.type === 'ROUTE').length, 1);
  assert.equal(h.session.failureCode(), null);
  await closeHarness(h);
});

test('worker_ready_gate_bound', async () => {
  // I-10 M28: an ACTION that reaches the worker before READY is denied without running.
  let hanging;
  const reached = new Promise(resolve => { hanging = resolve; });
  const observed = {};
  const start = startHarness({ observed, fake: { gotoHang: () => hanging() } }).catch(error => error);
  await reached;
  await observed.links.controller.write(inheritedFrame({ version: 1, runId: observed.runId, sequence: 1, type: 'ACTION',
    payload: { actionId: 1, action: 'LOGIN_SESSION', payload: login() } }));
  assert.equal(await settled(() => decodedFrames(observed.links.logs, 'worker').some(frame => frame.type === 'ERROR')), true);
  const error = decodedFrames(observed.links.logs, 'worker').find(frame => frame.type === 'ERROR');
  assert.deepEqual(error.payload, { actionId: 1, code: 'ACTION_DENIED' });
  assert.equal(observed.fake.calls.selectors.some(row => row[0] === 'placeholder'), false);
  assert.equal(decodedFrames(observed.links.logs, 'worker').some(frame => frame.type === 'READY'), false);
  assert.equal((await start) instanceof Error, true);
});

test('route_backlog_bound_at_16', async () => {
  // I-10 M37: while 16 route decisions are pending, a 17th request is aborted locally with no ROUTE frame.
  const h = await startHarness();
  const release = h.links.worker.holdNextWrite();
  const dispositions = new Array(17).fill(null);
  const request = () => ({ method: () => 'GET', url: () => BACKEND + '/api/me', headers: () => ({ accept: 'application/json', origin: FRONTEND }), postDataBuffer: () => null });
  for (let index = 0; index < 17; index++) h.fake.calls.routeHandler({ request,
    continue: async () => { dispositions[index] = 'CONTINUE'; }, abort: async () => { dispositions[index] = 'ABORT'; } });
  assert.equal(await settled(() => dispositions[16] !== null), true);
  assert.equal(dispositions[16], 'ABORT');
  assert.deepEqual(dispositions.slice(0, 16), new Array(16).fill(null));
  release();
  assert.equal(await settled(() => decodedFrames(h.links.logs, 'worker').filter(frame => frame.type === 'ROUTE').length === 16), true);
  for (let turn = 0; turn < 20; turn++) await new Promise(resolve => setImmediate(resolve));
  assert.equal(decodedFrames(h.links.logs, 'worker').filter(frame => frame.type === 'ROUTE').length, 16);
});

// ---- Task 17: readiness and owner gates from worker observations (T13 I-4, I-5, I-9; m-3, m-4, m-9) ----

const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
const OWNER_BODY = Object.freeze({ user: Object.freeze({ id: 'owner-id', username: 'synthetic-owner' }) });
// The route policy's own gate binding shape (route-policy.cjs gate()) for a session and phase.
function gateBinding(scripted, phase, sessionHandle = scripted.session) {
  return Object.freeze({ runId: scripted.runId, sequence: 1, phase, configIdentity: '3'.repeat(64), wallMs: 160, monotonicMs: 1000,
    runDeadline: 1_201_000, policyEpoch: 1, gateEpoch: 1, sessionEpoch: 1, sessionHandle, expiresAt: 200 });
}
// A step that must succeed; at RED it fails as a named assertion rather than an unhandled rejection.
async function settles(promise, message) { let value; await assert.doesNotReject(async () => { value = await promise; }, message); return value; }
function workerResults(h) { return decodedFrames(h.links.logs, 'worker').filter(frame => frame.type === 'RESULT').map(frame => frame.payload); }

test('worker_readiness_negatives_fail_through_worker', async () => {
  // T13 I-4 (reviewer M1): the worker's readiness check is exercised through the real worker. Every
  // case below is READINESS_FAILED from the worker itself (its ERROR frame), and sets no gate.
  const control = await startHarness();
  await control.session.perform('LOGIN_SESSION', login(), () => {});
  assert.equal(await within(ready(control.session), 2000), 'RESOLVED', 'a contract-2 HTTP 200 body passes');
  await closeHarness(control);
  const cases = [];
  for (const name of READINESS_CHECKS) { const body = readinessBody(); body.checks[name] = { status: 'fail' }; cases.push(['check ' + name, { body }]); }
  for (const key of Object.keys(readinessBody().automation)) { const body = readinessBody(); body.automation[key] = !body.automation[key]; cases.push(['automation ' + key, { body }]); }
  const missingCheck = readinessBody(); delete missingCheck.checks.persistence;
  const unknownCheck = readinessBody(); unknownCheck.checks.releaseReady = { status: 'pass' };
  const missingFlag = readinessBody(); delete missingFlag.automation.activationAuthorized;
  const stringCheck = readinessBody(); stringCheck.checks.paperMode = 'pass';
  cases.push(['contractVersion 1', { body: readinessBody({ contractVersion: 1 }) }], ['profile', { body: readinessBody({ profile: 'owner-paper' }) }],
    ['runtimeReady false', { body: readinessBody({ runtimeReady: false }) }], ['maintenanceReady false', { body: readinessBody({ maintenanceReady: false }) }],
    ['HTTP 503 with a passing body', { body: readinessBody(), status: 503 }], ['HTTP 503 runtime not ready', { body: readinessBody({ runtimeReady: false }), status: 503 }],
    ['missing check', { body: missingCheck }], ['unknown check', { body: unknownCheck }], ['missing automation flag', { body: missingFlag }],
    ['check not an object', { body: stringCheck }], ['body not JSON', { body: readinessBody(), raw: 'not json' }]);
  assert.equal(cases.length, 12 + 5 + 11);
  for (const [name, c] of cases) {
    const h = await startHarness({ fake: { observationBodies: { '/api/readiness': c.body },
      responseStatus: c.status ? { '/api/readiness': c.status } : undefined, rawBodies: c.raw ? { '/api/readiness': c.raw } : undefined } });
    await h.session.perform('LOGIN_SESSION', login(), () => {});
    await assert.rejects(ready(h.session), { code: 'READINESS_FAILED', workerCode: 'READINESS_FAILED' }, name);
    assert.deepEqual(decodedFrames(h.links.logs, 'worker').find(frame => frame.type === 'ERROR')?.payload, { actionId: 2, code: 'READINESS_FAILED' }, name);
    // The owner GET never ran: readiness failed first.
    assert.deepEqual(h.fake.calls.events.filter(event => event.startsWith('evaluate:')), ['evaluate:' + BACKEND + '/api/readiness'], name);
    assert.equal(h.session.currentGates(), null, name);
  }
});

test('worker_readiness_result_is_digest_only_and_bound', async () => {
  // C9 SESSION_READINESS: GET /api/readiness then GET /api/me; the result carries only SHA-256 digests
  // of the exact response bytes, bound to the run, phase and sequence. No body content leaves the worker.
  const h = await startHarness();
  await h.session.perform('LOGIN_SESSION', login(), () => {});
  const result = await settles(ready(h.session, B_PHASE, 7), 'SESSION_READINESS resolves (C9)');
  const frame = workerResults(h).at(-1);
  assert.deepEqual(Object.keys(frame).sort(), ['actionId', 'checkedAtMonotonicMs', 'ownerDigest', 'phase', 'readinessDigest', 'runId', 'sequence', 'sessionFingerprint', 'status']);
  assert.deepEqual({ ...frame, sessionFingerprint: undefined }, { actionId: 2, status: 'READINESS_OBSERVED', runId: h.runId, phase: B_PHASE, sequence: 7,
    sessionFingerprint: undefined, readinessDigest: sha256(JSON.stringify(readinessBody())), ownerDigest: sha256(JSON.stringify(OWNER_BODY)), checkedAtMonotonicMs: 1000 });
  assert.match(frame.sessionFingerprint, /^[0-9a-f]{64}$/);
  assert.deepEqual(h.fake.calls.events.filter(event => event.startsWith('evaluate:')), ['evaluate:' + BACKEND + '/api/readiness', 'evaluate:' + BACKEND + '/api/me']);
  const sent = Buffer.concat(h.links.logs.filter(row => row.from === 'worker').map(row => row.bytes)).toString();
  for (const content of ['owner-paper-maintenance', 'ownerConfiguration', 'synthetic-owner', 'owner-id', 'private-cookie']) assert.equal(sent.includes(content), false, content);
  // The controller minted the two gates for this phase and sequence; the result itself is private.
  const gates = h.session.currentGates();
  assert.deepEqual([gates.phase, gates.sequence], [B_PHASE, 7]);
  assert.throws(() => JSON.stringify(result), { code: 'PRIVATE_HANDLE' });
  assert.throws(() => JSON.stringify(gates.readiness), { code: 'PRIVACY_FAILED' });
  const value = h.session.claimResult(result, B_PHASE, 7);
  assert.deepEqual([value.kind, value.readinessDigest, value.ownerDigest, value.readiness, value.owner],
    ['READINESS_OBSERVED', frame.readinessDigest, frame.ownerDigest, gates.readiness, gates.owner]);
  await closeHarness(h);
});

test('readiness_owner_and_cookie_checked_through_worker', async () => {
  // T13 m-4: readiness re-reads /api/me through the worker; a changed owner or cookie sets no gate.
  let owner = 'owner-id';
  const changed = await startHarness({ fake: { ownerId: () => owner } });
  await changed.session.perform('LOGIN_SESSION', login(), () => {});
  owner = 'different-owner';
  await assert.rejects(ready(changed.session), { code: 'IDENTITY_MISMATCH', workerCode: 'OWNER_MISMATCH' });
  assert.equal(changed.session.currentGates(), null);
  let username = 'synthetic-owner';
  const renamed = await startHarness({ fake: { ownerUsername: () => username } });
  await renamed.session.perform('LOGIN_SESSION', login(), () => {});
  username = 'different-username';
  await assert.rejects(ready(renamed.session), { code: 'IDENTITY_MISMATCH', workerCode: 'OWNER_MISMATCH' });
  // Readiness needs a bound session: before LOGIN_SESSION it is refused by the controller, with no ACTION.
  const early = await startHarness();
  await assert.rejects(ready(early.session), { code: 'ACTION_DENIED' });
  assert.equal(decodedFrames(early.links.logs, 'controller').some(frame => frame.type === 'ACTION'), false);
  await closeHarness(early);
});

test('readiness_proof_cannot_be_minted_from_literal_or_clone', async () => {
  // T13 I-4 (review D5): the literal-minted ReadinessProof is gone. The only readiness evidence is a
  // nominal WorkerGateHandle that browser.cjs mints from a worker SESSION_READINESS result.
  const observation = require(path.join(ROOT, 'guest/observation.cjs'));
  assert.equal(Object.hasOwn(observation, 'validateReadiness'), false, 'literal-minted readiness proof removed');
  assert.equal(typeof observation.readinessPredicate, 'function');
  assert.equal(observation.readinessPredicate(readinessBody()), true);
  assert.equal(observation.readinessPredicate(structuredClone(readinessBody())), true, 'the predicate is a boolean, never a proof');
  const s = await scriptedSession();
  await s.session.perform('LOGIN_SESSION', login(), () => {});
  await ready(s.session);
  const gates = s.session.currentGates(), binding = gateBinding(s, B_PHASE);
  const adapters = receipts.createReceiptAdapters(s.routeFixture.trust, s.api.isBrowserSession);
  assert.equal(adapters.verifyGate('readiness', gates.readiness, binding), true, 'control');
  assert.equal(adapters.verifyGate('owner', gates.owner, binding), true, 'control');
  for (const kind of ['readiness', 'owner']) {
    for (const [name, forged] of [['literal', Object.freeze({ kind: kind.toUpperCase() + '_GATE' })], ['spread', { ...gates[kind] }],
      ['structuredClone', structuredClone(gates[kind])], ['prototype copy', Object.assign(Object.create(Object.getPrototypeOf(gates[kind])), gates[kind])],
      ['receipt literal', Object.freeze({ kind: 'MAINTENANCE_RECEIPT' })]]) {
      assert.equal(adapters.verifyGate(kind, forged, binding), false, kind + ' ' + name);
    }
  }
  // The minting authority is claimed once, by browser.cjs; no caller can mint from a literal.
  assert.throws(() => receipts.claimWorkerGateAuthority(), { code: 'REPLAY' });
  // One readiness per phase: a second SESSION_READINESS (even a replayed one) mints no second pair.
  await assert.rejects(ready(s.session, B_PHASE, 2), { code: 'REPLAY' });
  assert.equal(s.session.currentGates().readiness, gates.readiness);
  // Without the injected BrowserSession brand (P20), the worker-gate kinds verify nothing.
  assert.equal(receipts.createReceiptAdapters(s.routeFixture.trust).verifyGate('readiness', gates.readiness, binding), false);
  assert.throws(() => receipts.createReceiptAdapters(s.routeFixture.trust, {}), { code: 'IDENTITY_MISMATCH' });
  // Adapters of an unrelated run's trust do not accept this session's gates.
  const other = budgetFixture({ runId: s.runId, configIdentity: '3'.repeat(64) });
  assert.equal(receipts.createReceiptAdapters(other.trust, s.api.isBrowserSession).verifyGate('readiness', gates.readiness, binding), false);
  await s.session.close();
});

test('deeper_routes_admitted_only_after_worker_gate_handles', async () => {
  // T13 I-5: the route policy's owner and readiness gates now have an honest input. The real
  // adapter's verifyGate (P20: three arguments, BrowserSession brand injected) accepts only the
  // WorkerGateHandles minted for this BrowserSession and phase, and only while they are current.
  const s = await scriptedSession(), other = await scriptedSession({ runId: s.runId });
  const f = s.routeFixture, adapters = receipts.createReceiptAdapters(f.trust, s.api.isBrowserSession), original = f.context.verifyGate;
  f.context.verifyGate = (kind, handle, binding) => ['readiness', 'owner'].includes(kind) ? adapters.verifyGate(kind, handle, binding) : original(kind, handle, binding);
  f.state.sessionHandle = s.session;
  // A route denial latches its policy (ROUTE_DENIED afterwards), so each admission uses a fresh
  // policy over the same release, assets, context and snapshot state.
  const admit = (path, queryPairs = []) => {
    const policy = policyAPI.createPolicy(f.release, f.assets, f.context);
    return policyAPI.admitRequest(f.request(path, { queryPairs }), policy);
  };
  const performance = () => admit('/api/robotrader/performance', [['environment', 'paper']]);
  // Denied before: no gate, then the fixture's stand-in objects (no longer accepted).
  f.state.readiness = null; f.state.owner = null;
  assert.deepEqual(performance(), { kind: 'FAIL', code: 'READINESS_FAILED' });
  f.state.readiness = f.brand('readiness'); f.state.owner = f.brand('owner');
  assert.deepEqual(performance(), { kind: 'FAIL', code: 'READINESS_FAILED' });
  // Readiness and /api/me themselves are zero-cost gate inputs, admitted without the gates.
  assert.equal(admit('/api/readiness').kind, 'ELIGIBLE');
  await s.session.perform('LOGIN_SESSION', login(), () => {});
  await settles(ready(s.session), 'SESSION_READINESS resolves (C9)');
  const before = s.session.currentGates();
  f.state.readiness = before.readiness; f.state.owner = before.owner;
  assert.equal(performance().kind, 'ELIGIBLE', 'admitted after both gates are set');
  // A foreign BrowserSession (same run id) with this session's gates.
  await other.session.perform('LOGIN_SESSION', login(), () => {});
  await ready(other.session);
  f.state.sessionHandle = other.session;
  assert.deepEqual(admit('/api/robotrader/settings'), { kind: 'FAIL', code: 'READINESS_FAILED' }, 'foreign session');
  f.state.readiness = other.session.currentGates().readiness; f.state.owner = other.session.currentGates().owner;
  f.state.sessionHandle = s.session;
  assert.deepEqual(admit('/api/robotrader/settings'), { kind: 'FAIL', code: 'READINESS_FAILED' }, 'foreign gates');
  // Kind confusion: the readiness handle reused as the owner gate.
  f.state.readiness = before.readiness; f.state.owner = before.readiness;
  assert.deepEqual(admit('/api/robotrader/settings'), { kind: 'FAIL', code: 'READINESS_FAILED' }, 'readiness handle as owner');
  // Another phase: the BEFORE gates in phase C.
  f.state.owner = before.owner; f.state.phase = C_PHASE;
  assert.deepEqual(performance(), { kind: 'FAIL', code: 'READINESS_FAILED' }, 'other phase');
  // The AFTER readiness mints a new pair for C and retires the BEFORE pair (once per phase).
  await ready(s.session, C_PHASE, 2);
  const after = s.session.currentGates();
  f.state.readiness = after.readiness; f.state.owner = after.owner;
  assert.equal(performance().kind, 'ELIGIBLE', 'admitted in C with the C gates');
  f.state.phase = B_PHASE; f.state.readiness = before.readiness; f.state.owner = before.owner;
  assert.deepEqual(admit('/api/robotrader/audit', [['limit', '25']]), { kind: 'FAIL', code: 'READINESS_FAILED' }, 'reused BEFORE gates');
  // A closed session's gates are retired.
  f.state.phase = C_PHASE; f.state.readiness = after.readiness; f.state.owner = after.owner;
  await s.session.close();
  assert.deepEqual(admit('/api/robotrader/audit', [['limit', '25']]), { kind: 'FAIL', code: 'READINESS_FAILED' }, 'closed session');
  await other.session.close();
});

test('robo_view_requires_worker_readiness_gates', async () => {
  // T13 I-4/I-5 (M12, controller and worker layers): a view runs its deeper routes only after the
  // readiness and owner gates of its own phase are set.
  const h = await startHarness();
  await h.session.perform('LOGIN_SESSION', login(), () => {});
  const actions = () => decodedFrames(h.links.logs, 'controller').filter(frame => frame.type === 'ACTION').length;
  await assert.rejects(h.session.perform('OBSERVE_VIEW', { phase: B_PHASE, view: 'ROBO' }), { code: 'READINESS_FAILED' });
  assert.equal(actions(), 1, 'no ACTION frame without gates');
  await ready(h.session);
  // Gates of one phase do not open a view of another.
  await assert.rejects(h.session.perform('OBSERVE_VIEW', { phase: C_PHASE, view: 'ROBO' }), { code: 'READINESS_FAILED' });
  assert.equal(actions(), 2);
  const result = await h.session.perform('OBSERVE_VIEW', { phase: B_PHASE, view: 'ROBO' });
  assert.equal(h.session.inspectResult(result).sequence, 1);
  await closeHarness(h);
  // The worker refuses a view whose phase has no worker readiness, before any GET or navigation.
  const raw = await startHarness();
  await raw.session.perform('LOGIN_SESSION', login(), () => {});
  const sequence = decodedFrames(raw.links.logs, 'controller').length + 1;
  await raw.links.controller.write(inheritedFrame({ version: 1, runId: raw.runId, sequence, type: 'ACTION',
    payload: { actionId: 2, action: 'OBSERVE_VIEW', payload: { phase: B_PHASE, view: 'ROBO' } } }));
  assert.equal(await settled(() => decodedFrames(raw.links.logs, 'worker').some(frame => frame.type === 'ERROR')), true);
  assert.deepEqual(decodedFrames(raw.links.logs, 'worker').find(frame => frame.type === 'ERROR').payload, { actionId: 2, code: 'READINESS_FAILED' });
  assert.equal(raw.fake.calls.events.some(event => event.startsWith('evaluate:')), false);
  assert.equal(raw.fake.calls.selectors.some(row => row[0] === 'role' && row[1] === 'link'), false);
});

test('worker_result_has_no_constant_freshness_claims', async () => {
  // T13 I-9: the view result drops the constant `fresh`, `source`, `brokerError` and `noError`.
  const source = fs.readFileSync(WORKER, 'utf8').replace(/\s+/g, '');
  for (const constant of ['fresh:true', "source:'alpaca-paper'", 'source:"alpaca-paper"', 'brokerError:false', 'noError:true', 'readinessValidation'])
    assert.equal(source.includes(constant), false, constant);
  const h = await startHarness();
  await h.session.perform('LOGIN_SESSION', login(), () => {}); await ready(h.session);
  // Before ROBO, a view of the phase has no PAPER-health facts to report.
  await h.session.perform('OBSERVE_VIEW', { phase: B_PHASE, view: 'ACTIVITY' });
  const early = workerResults(h).at(-1);
  assert.deepEqual([early.source, early.brokerError, early.noError], [null, null, true]);
  await h.session.perform('OBSERVE_VIEW', { phase: B_PHASE, view: 'ROBO' });
  const robo = workerResults(h).at(-1);
  assert.deepEqual(Object.keys(robo).sort(), ['actionId', 'brokerError', 'fingerprint', 'noError', 'phase', 'renderedCount', 'renderedData',
    'routeCount', 'schemaValidation', 'sequence', 'source', 'status', 'validEmptyState', 'view']);
  assert.deepEqual([robo.source, robo.brokerError, robo.noError, robo.sequence], ['alpaca-paper', false, true, 1]);
  await h.session.perform('OBSERVE_VIEW', { phase: B_PHASE, view: 'PORTFOLIO' });
  assert.deepEqual([workerResults(h).at(-1).source, workerResults(h).at(-1).brokerError], ['alpaca-paper', false], 'the phase PAPER-health facts');
  await closeHarness(h);
  // `source` is derived from the PAPER-health body: a second connected Alpaca adapter in the same
  // body leaves no single PAPER source, so the worker reports none.
  const health = { mongo: { connected: true, status: 'connected' },
    alpaca: { paper: { connected: true, error: null, tradingBlocked: false, accountStatus: 'ACTIVE', buyingPower: 100 }, live: { connected: true } },
    scheduler: { phase1WorkerEnabled: false } };
  const two = await startHarness({ fake: { observationBodies: { '/api/robotrader/health': health } } });
  await two.session.perform('LOGIN_SESSION', login(), () => {}); await ready(two.session);
  await two.session.perform('OBSERVE_VIEW', { phase: B_PHASE, view: 'ROBO' });
  assert.equal(workerResults(two).at(-1).source, null);
  await closeHarness(two);
});

// Task 16c (owner decision 2026-11-20, "Move check to the bootstrap"; P76, P79): the uid-10002 worker
// never inspects other processes; the bootstrap does, at LAUNCH (inside COMMIT_BROWSER), POST_LOAD and FINAL.
test('controller_requires_bootstrap_post_load_family_before_session', async () => {
  const h = await startHarness();
  assert.deepEqual(h.familyCalls().map(call => call.point), ['POST_LOAD']);
  const [call] = h.familyCalls();
  assert.equal(call.worker.at(-1), 'READY', 'POST_LOAD follows READY');
  assert.equal(call.controller.includes('ACTION'), false, 'POST_LOAD precedes any action, so any credential');
  assert.equal(h.api.isBrowserSession(h.session), true);
  await closeHarness(h);
  // A refused or malformed bootstrap answer: no session, the role stopped, no ACTION reaches the worker.
  for (const answer of [() => { throw familyError(); }, () => { throw familyError('FAMILY_UNREADABLE'); },
    () => cleanFamily('FINAL'), () => ({ ...cleanFamily('POST_LOAD'), status: 'DIRTY' })]) {
    const observed = {};
    await assert.rejects(startHarness({ observed, familyInspect: answer }), { code: 'ROLE_INVALID' });
    assert.equal(observed.familyCalls().length, 1);
    assert.equal(observed.stops(), 1, 'the role is stopped');
    assert.equal(decodedFrames(observed.links.logs, 'controller').some(frame => frame.type === 'ACTION'), false);
  }
  // Worker-authored family facts are never evidence: a FAMILY frame from the worker is FRAME_DENIED,
  // and a refused bootstrap answer still keeps the session closed.
  for (const familyInspect of [undefined, () => { throw familyError(); }]) {
    const scripted = scriptedBrowser({ beforeReady: [['FAMILY', { status: 'CLEAN' }]], familyInspect });
    await assert.rejects(scripted.opened, { code: 'FRAME_DENIED' });
    assert.equal(scripted.stops(), 1);
    assert.deepEqual(scripted.familyCalls(), []);
    assert.equal(scripted.actions().length, 0);
  }
  // Control: the same scripted worker without the FAMILY frame opens after one bootstrap POST_LOAD.
  const control = scriptedBrowser({ familyInspect: point => cleanFamily(point) });
  const session = await control.opened;
  assert.deepEqual(control.familyCalls().map(row => row.point), ['POST_LOAD']);
  await session.close();
});

test('controller_final_family_inspection_before_close', async () => {
  const h = await startHarness();
  const { workerExit } = await closeHarness(h);
  assert.deepEqual(h.familyCalls().map(call => call.point), ['POST_LOAD', 'FINAL']);
  assert.equal(h.familyCalls()[1].controller.includes('CLOSE'), false, 'FINAL precedes CLOSE');
  assert.equal(decodedFrames(h.links.logs, 'controller').filter(frame => frame.type === 'CLOSE').length, 1);
  assert.equal(workerExit.status, 'EXITED');
  // A refused or malformed FINAL: ROLE_INVALID latched, the role stopped, no CLOSE written.
  for (const answer of [() => { throw familyError(); }, () => ({ ...cleanFamily('FINAL'), ordinal: 2 }), () => cleanFamily('POST_LOAD')]) {
    const r = await startHarness({ familyInspect: point => point === 'FINAL' ? answer() : cleanFamily(point) });
    await assert.rejects(r.session.close(), { code: 'ROLE_INVALID' });
    assert.deepEqual(r.familyCalls().map(call => call.point), ['POST_LOAD', 'FINAL']);
    assert.equal(decodedFrames(r.links.logs, 'controller').some(frame => frame.type === 'CLOSE'), false);
    assert.equal(r.stops(), 1); assert.equal(r.session.failureCode(), 'ROLE_INVALID');
    await assert.rejects(r.session.perform('SESSION_OBSERVATION', {}), { code: 'ROLE_INVALID' });
  }
  // A latched session goes straight to its stop, with no FINAL.
  const scripted = await scriptedSession();
  await scripted.send('BOGUS', {});
  assert.equal(await settled(() => scripted.session.failureCode() !== null), true);
  await assert.rejects(scripted.session.close(), { code: 'INVALID_FRAME' });
  assert.deepEqual(scripted.familyCalls().map(call => call.point), ['POST_LOAD']);
  assert.equal(scripted.written().includes('"CLOSE"'), false);
});

test('worker_reads_only_its_own_proc', async () => {
  // E1: a sandboxed Chromium child is non-dumpable, so its /proc/<pid>/fd is owned by root and the
  // capability-less worker cannot read it (fs/proc/base.c:1845-1861, :3250). Here any /proc/<n>/...
  // other than /proc/self throws EACCES; the real worker, entered as inherited, still reaches READY.
  const fake = fakePlaywright(), runId = crypto.randomBytes(16).toString('hex'), key = '6'.repeat(64);
  const binding = compositionBinding(runId), identity = { childId: '7'.repeat(32), pipeId: '8'.repeat(32) };
  const routeFixture = budgetFixture({ runId, configIdentity: binding.configIdentity, assetPath: '/static/js/main.js',
    assetBody: Buffer.from('abc'), extraAssets: [INDEX_ASSET] });
  const bundle = receipts.createBrowserAssetBundle(routeFixture.release, routeFixture.assets, routeFixture.trust, routeFixture.releaseBytes, routeFixture.assetBytes);
  const workerCfg = JSON.parse(JSON.stringify(receipts.inspectBrowserControllerConfig(receipts.createBrowserControllerConfig(routeFixture.release,
    routeFixture.assets, routeFixture.trust, bundle, { runtime: JSON.parse(JSON.stringify(controller().RUNTIME_PINS)), paths: { ...PATHS } }, binding))));
  const links = duplex(topology({ runId })), own = fakeProc(selfProcesses()), denied = [], touched = [];
  function guarded(method) {
    return (target, ...args) => { touched.push(String(target));
      if (/^\/proc\/[0-9]+(?:\/|$)/.test(String(target))) { denied.push(String(target)); throw procError('EACCES', target); }
      if (typeof own[method] !== 'function') throw procError('ENOENT', target);
      return own[method](target, ...args); };
  }
  const fsBinding = { promises:{stat:async()=>({})}, readFileSync: guarded('readFileSync'), readdirSync: guarded('readdirSync'), opendirSync: guarded('opendirSync'),
    readlinkSync: guarded('readlinkSync'), statSync: guarded('statSync'),
    writeSync(fd, bytes, start, length) { assert.equal(fd, 4); return length; }, closeSync() {} };
  const queued = [inheritedFrame({ version: 1, kind: 'BROWSER_WORKER_INIT', binding, role: 'BROWSER', ...identity, channelKeyHex: key })];
  const reader = { read: async () => queued.length ? queued.shift() : new Promise(() => {}), drain: () => [], close() {} };
  const workerAPI = worker({ chromium: fake.chromium }, receipts, async () => {
    const reservation = Object.freeze({});
    return Object.freeze({
      async prepare() { return reservation; },
      inspectPreparedBrowserConfig() { return workerCfg; },
      async commitFixedBrowserLaunch(value, launchPinnedBrowser) { assert.equal(value, reservation);
        return Object.freeze({ status: 'STARTED', browserOwner: await launchPinnedBrowser(), applicationPipe: links.worker }); },
    });
  }, { process });
  const exit = workerAPI.inheritedMain(['--inherited'], { fs: fsBinding, reader, clock: { sample: () => [160, 1000] },
    platform: 'linux', arch: 'arm64', uid: 10002 });
  assert.equal(await settled(() => decodedFrames(links.logs, 'worker').some(frame => ['READY', 'ERROR'].includes(frame.type)), 2000), true);
  assert.deepEqual(decodedFrames(links.logs, 'worker').map(frame => [frame.type, frame.payload.code]),
    [['ASSETS', undefined], ['READY', undefined]], 'the worker reaches READY without reading another process');
  assert.deepEqual(denied, []);
  assert.ok(touched.includes('/proc/self/status') && touched.includes('/proc/self/fd'), 'the startup self-check still runs');
  await links.controller.write(inheritedFrame({ version: 1, runId, sequence: 1, type: 'CLOSE', payload: {} }));
  assert.equal(await exit, 0);
  assert.equal(decodedFrames(links.logs, 'worker').at(-1).type, 'EXIT');
  // P79: the worker's family reader and its pipe hook are gone; the self-check readers stay.
  assert.equal(Object.hasOwn(workerAPI, 'inspectNativeFamily'), false, 'the family reader is not exported');
  const source = fs.readFileSync(WORKER, 'utf8');
  for (const removed of ['inspectBrowserFamily', 'inspectNativeFamily', 'childPids', '/task/'])
    assert.equal(source.includes(removed), false, removed);
});

module.exports = { startHarness, closeHarness, scriptedBrowser, scriptedSession, login, settled, within, decodedFrames, ready, readinessBody, FRONTEND, BACKEND };
