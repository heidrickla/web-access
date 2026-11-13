// Runs the opening of a server from web/app.js outside a browser, against a stand-in proxy, to
// check that a server that wakes on LAN is connected to only once it has answered.
//   node tests/js/wake.mjs                (APP_JS=<path> checks another copy of app.js)
import fs from 'node:fs';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const path = process.env.APP_JS || fileURLToPath(new URL('../../web/app.js', import.meta.url));
const source = fs.readFileSync(path, 'utf8');

/// A top-level function declaration's text, found by name, braces matched from the `) {` that ends
/// its parameters.
function extract(name) {
  const start = source.search(new RegExp(`^(async )?function ${name}\\(`, 'm'));
  if (start < 0) throw new Error(`app.js has no function ${name}`);
  let depth = 0;
  for (let i = source.indexOf(') {', start) + 2; i < source.length; i++) {
    if (source[i] === '{') depth++;
    else if (source[i] === '}' && --depth === 0) return source.slice(start, i + 1);
  }
  throw new Error(`unbalanced braces in ${name}`);
}

let passed = 0;
let failed = 0;
function check(name, ok, detail = '') {
  if (ok) { passed++; console.log('PASS ' + name); }
  else { failed++; console.log('FAIL ' + name + (detail ? ': ' + detail : '')); }
}

/// A promise and the functions that settle it.
function deferred() {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return { promise, resolve };
}

/// Lets every pending promise callback run.
const settle = () => new Promise(r => setImmediate(r));

/// A page with `server` being opened. `wake` is the deferred wake requests answer through, or a list
/// of them, one per request in order; `saved` makes /api/connect hand back a saved credential;
/// `typed` is what the dialog returns.
function page({ server, wake, saved = false, typed = { username: 'ops', password: 'pw', domain: '', save: false } }) {
  const wakes = Array.isArray(wake) ? [...wake] : null;
  const line = { hidden: true, textContent: '', classList: { toggle() {} } };
  const ctx = {
    calls: [],      // every request, in order
    sessions: [],   // { ticket } per runSession
    dialogs: 0,
    said: [],
    line,
    opening: server,
    wakeShown: null,
    clientReady: Promise.resolve(),
    SignedOut: class extends Error {},
    $: id => (id === 'signin-wake' ? line : null),
    showLogin: () => ctx.said.push('signed out'),
    loadServers: () => {},
    setTimeout: () => 0,
    Promise, Error, String, JSON,
  };
  let tickets = 0;
  ctx.say = (text, bad) => ctx.said.push((bad ? '!' : '') + text);
  ctx.api = (method, p) => {
    ctx.calls.push(method + ' ' + p);
    if (p.endsWith('/wake')) return (wakes ? wakes.shift() : wake).promise;
    if (p === '/api/connect') {
      tickets++;
      return Promise.resolve({
        ticket: 't' + tickets,
        credential: saved && tickets === 1 ? { username: 'ops', password: 'pw', domain: '' } : null,
      });
    }
    return Promise.reject(new Error('unexpected ' + p));
  };
  ctx.askCredentials = () => { ctx.dialogs++; return Promise.resolve(typed && { ...typed }); };
  ctx.runSession = (s, ticket) => { ctx.sessions.push({ ticket }); return Promise.resolve({ connected: true }); };
  vm.createContext(ctx);
  vm.runInContext(['showWake', 'wakeServer', 'connectTo'].map(extract).join('\n'), ctx);
  return ctx;
}

const WAKING = { id: 7, name: 'ws-01', wake: true };

{
  const wake = deferred();
  const ctx = page({ server: WAKING, wake, saved: true });
  const done = ctx.connectTo(WAKING, 7);
  await settle();
  check('a server that wakes on LAN is sent a wake request when it is opened',
    ctx.calls[0] === 'POST /api/me/servers/7/wake', JSON.stringify(ctx.calls));
  check('and the sign-in says it is waking', ctx.line.textContent === 'Waking ws-01…' && !ctx.line.hidden,
    JSON.stringify(ctx.line));
  check('a saved credential does not connect before the server has answered', ctx.sessions.length === 0,
    JSON.stringify(ctx.sessions));
  wake.resolve({ state: 'woke', secs: 41 });
  await done;
  check('once it has woken, it connects', ctx.sessions.length === 1, JSON.stringify(ctx.sessions));
  check('with a ticket taken after the wake, not the one that aged through it',
    ctx.sessions[0] && ctx.sessions[0].ticket === 't2', JSON.stringify(ctx.sessions));
  check('and the sign-in says it is awake', ctx.line.textContent === 'Awake', ctx.line.textContent);
}

{
  const wake = deferred();
  const ctx = page({ server: WAKING, wake });
  const done = ctx.connectTo(WAKING, 7);
  await settle();
  check('the credentials dialog opens while the server is waking', ctx.dialogs === 1, String(ctx.dialogs));
  check('and Connect waits for the wake', ctx.sessions.length === 0, JSON.stringify(ctx.sessions));
  wake.resolve({ state: 'woke', secs: 12 });
  await done;
  check('then connects', ctx.sessions.length === 1, JSON.stringify(ctx.sessions));
}

{
  const wake = deferred();
  const ctx = page({ server: WAKING, wake, saved: true });
  const done = ctx.connectTo(WAKING, 7);
  wake.resolve({ state: 'no_answer', secs: 90 });
  await done;
  check('a server that did not answer is not connected to', ctx.sessions.length === 0,
    JSON.stringify(ctx.sessions));
  check('and the page says so, and how to try again',
    ctx.said.some(t => t === '!ws-01 did not answer after 90 s. Open it again to try again.'), JSON.stringify(ctx.said));
  check('and the sign-in line says so too', ctx.line.textContent === 'ws-01 did not answer after 90 s',
    ctx.line.textContent);
}

{
  const failing = Promise.reject(new Error('the wake packet could not be sent'));
  failing.catch(() => {});   // handled here too, so a page that never asks cannot end the run
  const ctx = page({ server: WAKING, wake: { promise: failing } });
  await ctx.connectTo(WAKING, 7);
  check('a wake that failed does not connect either', ctx.sessions.length === 0, JSON.stringify(ctx.sessions));
}

{
  const wake = deferred();
  const ctx = page({ server: WAKING, wake, saved: true });
  wake.resolve({ state: 'awake', secs: 0 });
  await ctx.connectTo(WAKING, 7);
  check('a server already awake connects at once with the ticket it was given',
    ctx.sessions.length === 1 && ctx.sessions[0].ticket === 't1', JSON.stringify(ctx.sessions));
}

{
  const server = { id: 8, name: 'dc-01', wake: false };
  const ctx = page({ server, wake: deferred(), saved: true });
  await ctx.connectTo(server, 8);
  check('a server without wake-on-LAN is not sent a wake request',
    !ctx.calls.some(c => c.endsWith('/wake')) && ctx.sessions.length === 1, JSON.stringify(ctx.calls));
  check('and the sign-in shows no wake line', ctx.line.hidden, JSON.stringify(ctx.line));
}

{
  const first = deferred();
  const second = deferred();
  const other = { id: 9, name: 'ws-02', wake: true };
  const ctx = page({ server: WAKING, wake: [first, second], typed: null });
  await ctx.connectTo(WAKING, 7);   // cancelled while ws-01 was still waking
  ctx.opening = other;
  const done = ctx.connectTo(other, 9);
  first.resolve({ state: 'no_answer', secs: 90 });
  await settle();
  check('a wake from an earlier opening does not overwrite the one now shown',
    ctx.line.textContent === 'Waking ws-02…', ctx.line.textContent);
  check('nor speak over the server now being opened',
    !ctx.said.some(t => t.includes('ws-01 did not answer')), JSON.stringify(ctx.said));
  second.resolve({ state: 'awake', secs: 0 });
  await done;
}

console.log(`passed=${passed} failed=${failed}`);
process.exitCode = failed ? 1 : 0;
