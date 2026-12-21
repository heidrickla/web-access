// Runs the opening of a server from web/app.js outside a browser, against a stand-in proxy, to
// check what happens when the proxy refuses the server's certificate: it is shown, an administrator
// can trust exactly the digest shown, and only then is the connection tried again.
//   node tests/js/certs.mjs                (APP_JS=<path> checks another copy of app.js)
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

/// A top-level `const` statement on one line, found by name.
function constant(name) {
  const m = source.match(new RegExp(`^const ${name} = .*;$`, 'm'));
  if (!m) throw new Error(`app.js has no const ${name}`);
  return m[0];
}

let passed = 0;
let failed = 0;
function check(name, ok, detail = '') {
  if (ok) { passed++; console.log('PASS ' + name); }
  else { failed++; console.log('FAIL ' + name + (detail ? ': ' + detail : '')); }
}

const SEEN = {
  sha256: 'AB:'.repeat(31) + 'CD', readable: true, subject: 'CN=lab-01', issuer: 'CN=lab-01',
  self_signed: true, names: ['lab-01'], not_before: 1767225600, not_after: 1798761600,
};

/// A page opening `server`. The first session is refused for its certificate; `answer` is how the
/// certificate dialog is closed, `admin` whether this user may trust it, `after` what the session
/// tried again reports.
function page({ admin, answer, after = { connected: true }, pinned = null }) {
  const node = () => ({ hidden: false, textContent: '', className: '', focus() {}, children: [],
    replaceChildren() { this.children = []; }, append(...c) { this.children.push(...c); } });
  const nodes = {};
  const dialog = {
    returnValue: '', listener: null, shown: 0,
    addEventListener(_, f) { this.listener = f; },
    removeEventListener() { this.listener = null; },
    showModal() { this.shown++; this.returnValue = answer; setImmediate(() => this.listener && this.listener()); },
  };
  const ctx = {
    calls: [], bodies: [], sessions: [], said: [], nodes, dialog,
    clientReady: Promise.resolve(),
    SignedOut: class extends Error {},
    document: { createElement: () => node() },
    $: id => (id === 'cert' ? dialog : (nodes[id] ||= node())),
    showLogin: () => ctx.said.push('signed out'),
    loadServers: () => {},
    showWake: () => {},
    setTimeout: () => 0,
    askCredentials: () => Promise.resolve({ username: 'ops', password: 'pw', domain: '', save: false }),
    Promise, Error, String, JSON, Date, Set,
  };
  let tickets = 0;
  ctx.say = (text, bad) => ctx.said.push((bad ? '!' : '') + text);
  ctx.api = (method, p, body) => {
    ctx.calls.push(method + ' ' + p);
    ctx.bodies.push(body);
    if (p === '/api/connect') return Promise.resolve({ ticket: 't' + ++tickets, credential: null });
    if (p === '/api/me/servers/7/certificate') {
      return Promise.resolve({ server: 'lab-01', seen: SEEN, pinned, can_trust: admin });
    }
    if (p === '/api/admin/servers/7/certificate') return Promise.resolve({ pinned: SEEN });
    return Promise.reject(new Error('unexpected ' + p));
  };
  ctx.runSession = (s, ticket, creds) => {
    ctx.sessions.push({ ticket, password: creds.password });
    // As runSession leaves it: the password kept only after a certificate refusal.
    const outcome = ctx.sessions.length === 1 ? { connected: false, certificate: true } : after;
    if (!outcome.certificate) creds.password = '';
    ctx.creds = creds;
    return Promise.resolve(outcome);
  };
  vm.createContext(ctx);
  vm.runInContext([constant('CERT_ALERTS'), ...['certificateRefused', 'offerCertificate', 'connectTo'].map(extract)].join('\n'), ctx);
  return ctx;
}

const SERVER = { id: 7, name: 'lab-01', wake: false };

{
  const ctx = page({ admin: true, answer: 'trust' });
  await ctx.connectTo(SERVER, 7);
  check('a refused certificate is shown', ctx.dialog.shown === 1, String(ctx.dialog.shown));
  const shown = ctx.nodes['cert-details'].children.map(n => n.textContent);
  check('with its subject, issuer, dates and SHA-256',
    shown.includes('CN=lab-01') && shown.includes('CN=lab-01 (self-signed)') && shown.includes(SEEN.sha256)
      && shown.some(t => t.includes(' to ')), JSON.stringify(shown));
  check('an administrator is offered to trust it', !ctx.nodes['cert-trust'].hidden);
  const at = ctx.calls.indexOf('POST /api/admin/servers/7/certificate');
  check('trusting it sends the digest that was shown',
    at >= 0 && ctx.bodies[at].sha256 === SEEN.sha256, JSON.stringify(ctx.calls));
  check('and connects again with a fresh ticket and the same credentials',
    ctx.sessions.length === 2 && ctx.sessions[1].ticket !== ctx.sessions[0].ticket && ctx.sessions[1].password === 'pw',
    JSON.stringify(ctx.sessions));
  check('and the password is not kept afterwards', ctx.creds.password === '', ctx.creds.password);
}

{
  const ctx = page({ admin: true, answer: 'trust', after: { connected: false, certificate: true } });
  await ctx.connectTo(SERVER, 7);
  check('a second refusal after trusting is not tried a third time', ctx.sessions.length === 2,
    JSON.stringify(ctx.sessions));
  check('and its password is cleared too', ctx.creds.password === '', ctx.creds.password);
}

{
  const ctx = page({ admin: false, answer: 'trust' });
  await ctx.connectTo(SERVER, 7);
  check('a user who is not an administrator is not offered to trust it', ctx.nodes['cert-trust'].hidden);
  check('nor is anything trusted for them', !ctx.calls.some(c => c.startsWith('POST /api/admin/')),
    JSON.stringify(ctx.calls));
  check('and they are told to ask an administrator', ctx.nodes['cert-hint'].textContent.includes('administrator'));
  check('and the connection is not tried again', ctx.sessions.length === 1, JSON.stringify(ctx.sessions));
  check('and the password is not kept', ctx.creds.password === '', ctx.creds.password);
}

{
  const ctx = page({ admin: true, answer: 'cancel' });
  await ctx.connectTo(SERVER, 7);
  check('cancelling trusts nothing', !ctx.calls.some(c => c.startsWith('POST /api/admin/')),
    JSON.stringify(ctx.calls));
  check('and connects no more', ctx.sessions.length === 1, JSON.stringify(ctx.sessions));
  check('and keeps no password', ctx.creds.password === '', ctx.creds.password);
}

{
  const ctx = page({ admin: true, answer: 'cancel', pinned: { sha256: '01:'.repeat(31) + '02' } });
  await ctx.connectTo(SERVER, 7);
  check('a certificate that changed from the trusted one says so',
    ctx.nodes['cert-note'].textContent.includes('different certificate from the one trusted'),
    ctx.nodes['cert-note'].textContent);
}

{
  const ctx = page({ admin: true, answer: 'cancel' });
  const err = code => ({ rdcleanpathDetails: () => ({ tlsAlertCode: code, wsaErrorCode: null }) });
  check('an unknown issuer, a bad certificate or one out of its dates can be trusted',
    [48, 42, 45].every(c => ctx.certificateRefused(err(c))));
  check('a server that did not answer, or a handshake failure, cannot',
    !ctx.certificateRefused({ rdcleanpathDetails: () => ({ tlsAlertCode: null, wsaErrorCode: 10060 }) })
      && !ctx.certificateRefused(err(40)) && !ctx.certificateRefused(new Error('x')));
}

console.log(`passed=${passed} failed=${failed}`);
process.exitCode = failed ? 1 : 0;
