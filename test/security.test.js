/**
 * Security regression tests.
 *
 * Each describe block corresponds to a vulnerability that was identified and
 * fixed during the security review. These tests assert that the fix remains
 * in place; if any of them starts failing, a regression has likely been
 * introduced.
 */
const path = require('node:path');
const fs = require('node:fs');
const { expect } = require('chai');
const sinon = require('sinon');
const request = require('supertest');
const { MongoMemoryServer } = require('mongodb-memory-server');

// Load test-environment placeholders so third-party SDK constructors
// (stripe, twilio, etc.) don't throw on import.
process.loadEnvFile(path.join(__dirname, '.env.test'));

// Make sure rate limiters don't get in the way of the test suite itself.
// The rate-limit *presence* assertions below inspect the router stack directly
// rather than relying on runtime throttling.
process.env.RATE_LIMIT_GLOBAL = '10000';
process.env.RATE_LIMIT_STRICT = '10000';
process.env.RATE_LIMIT_LOGIN = '10000';

let mongoServer;
let app;
let apiController;
let userController;
let User;
let apiTest; // apiController._test
let userTest; // userController._test

before(async function () {
  this.timeout(60000);
  mongoServer = await MongoMemoryServer.create();
  process.env.MONGODB_URI = await mongoServer.getUri();
  /* eslint-disable global-require */
  app = require('../app');
  apiController = require('../controllers/api');
  userController = require('../controllers/user');
  User = require('../models/User');
  /* eslint-enable global-require */
  apiTest = apiController._test;
  userTest = userController._test;
});

after(async () => {
  if (mongoServer) await mongoServer.stop();
});

afterEach(() => {
  sinon.restore();
});

// ===========================================================================
// CRITICAL
// ===========================================================================

describe('CRITICAL #1 — Command Injection in getDiagnostics', () => {
  function call(query) {
    return new Promise((resolve) => {
      const req = { query };
      const res = {
        status(code) {
          this._status = code;
          return this;
        },
        json(body) {
          resolve({ status: this._status || 200, body });
        },
      };
      apiController.getDiagnostics(req, res, () => {});
    });
  }

  it('rejects shell metacharacters in port parameter', async () => {
    const r = await call({ host: 'example.com', port: '80;cat /etc/passwd' });
    expect(r.status).to.equal(400);
    expect(r.body.error).to.match(/invalid port/i);
  });

  it('rejects command substitution in port parameter', async () => {
    const r = await call({ host: 'example.com', port: '$(whoami)' });
    expect(r.status).to.equal(400);
  });

  it('rejects out-of-range port numbers', async () => {
    expect((await call({ host: 'example.com', port: '0' })).status).to.equal(400);
    expect((await call({ host: 'example.com', port: '99999' })).status).to.equal(400);
    expect((await call({ host: 'example.com', port: '-1' })).status).to.equal(400);
  });

  it('rejects non-string host (query-array injection)', async () => {
    const r = await call({ host: ['example.com', 'evil'], port: '80' });
    expect(r.status).to.equal(400);
  });

  it('still rejects shell metacharacters in host', async () => {
    const r = await call({ host: 'example.com;id', port: '80' });
    expect(r.status).to.equal(400);
  });

  it('uses execFile, not exec (no shell interpolation)', () => {
    // Regression guard: verify the module does not bind the shell-interpolating exec().
    const src = fs.readFileSync(path.join(__dirname, '..', 'controllers', 'api.js'), 'utf8');
    expect(src).to.match(/\bexecFile\b/);
    expect(src).to.not.match(/const\s*{\s*exec\s*}\s*=\s*require\(['"]node:child_process['"]\)/);
  });
});

describe('CRITICAL #2 — SSRF in getLinkPreview', () => {
  describe('isPrivateAddress (IPv4)', () => {
    const blocked = [
      '127.0.0.1',
      '127.255.255.255', // loopback
      '10.0.0.1',
      '10.255.255.255', // RFC1918
      '172.16.0.1',
      '172.31.255.255', // RFC1918
      '192.168.0.1',
      '192.168.255.255', // RFC1918
      '169.254.169.254', // cloud metadata
      '0.0.0.0',
      '100.64.0.1', // CGNAT
      '224.0.0.1', // multicast
    ];
    const allowed = ['8.8.8.8', '1.1.1.1', '93.184.216.34', '172.15.0.1', '172.32.0.1'];

    blocked.forEach((ip) => it(`blocks ${ip}`, () => expect(apiTest.isPrivateAddress(ip)).to.equal(true)));
    allowed.forEach((ip) => it(`allows ${ip}`, () => expect(apiTest.isPrivateAddress(ip)).to.equal(false)));
  });

  describe('isPrivateAddress (IPv6)', () => {
    const blocked = ['::1', '::', 'fc00::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1'];
    blocked.forEach((ip) => it(`blocks ${ip}`, () => expect(apiTest.isPrivateAddress(ip)).to.equal(true)));
    it('allows 2001:4860:4860::8888', () => expect(apiTest.isPrivateAddress('2001:4860:4860::8888')).to.equal(false));
  });

  describe('assertSafeFetchTarget', () => {
    it('rejects non-http(s) schemes', async () => {
      for (const url of ['file:///etc/passwd', 'ftp://example.com', 'gopher://evil', 'javascript:alert(1)']) {
        let threw = false;
        try {
          await apiTest.assertSafeFetchTarget(url);
        } catch {
          threw = true;
        }
        expect(threw, `${url} should be rejected`).to.equal(true);
      }
    });

    it('rejects literal private IPs', async () => {
      for (const url of ['http://127.0.0.1/', 'http://169.254.169.254/', 'http://[::1]/']) {
        let threw = false;
        try {
          await apiTest.assertSafeFetchTarget(url);
        } catch {
          threw = true;
        }
        expect(threw, `${url} should be rejected`).to.equal(true);
      }
    });

    it('rejects malformed URLs', async () => {
      let threw = false;
      try {
        await apiTest.assertSafeFetchTarget('not a url');
      } catch {
        threw = true;
      }
      expect(threw).to.equal(true);
    });
  });

  it('handler returns 400 when url is missing or non-string', async () => {
    const res1 = await request(app).get('/api/link-preview');
    expect(res1.status).to.equal(400);
    const res2 = await request(app).get('/api/link-preview?url[]=a&url[]=b');
    expect(res2.status).to.equal(400);
  });
});

describe('CRITICAL #3 — Path Traversal in getExportFile', () => {
  function call(filename) {
    return new Promise((resolve) => {
      const req = { query: { filename } };
      const res = {
        status(code) {
          this._status = code;
          return this;
        },
        send(body) {
          resolve({ status: this._status || 200, body });
        },
        download() {
          resolve({ status: 200, downloaded: true });
        },
      };
      apiController.getExportFile(req, res, (err) => resolve({ status: 500, err }));
    });
  }

  it('rejects ../ traversal', async () => {
    const r = await call('../../../etc/passwd');
    expect(r.status).to.equal(403);
  });

  it('rejects encoded traversal segments', async () => {
    const r = await call('..\\..\\..\\windows\\system32\\config\\sam');
    expect(r.status).to.equal(403);
  });

  it('rejects absolute paths', async () => {
    expect((await call('/etc/passwd')).status).to.equal(403);
    expect((await call('/tmp/x')).status).to.equal(403);
  });

  it('rejects sibling-directory prefix bypass', async () => {
    // If exportsDir is /app/exports, /app/exports-secret must not pass startsWith()
    const r = await call('../exports-secret/key.pem');
    expect(r.status).to.equal(403);
  });

  it('rejects non-string filename', async () => {
    const r = await call(['a', 'b']);
    expect(r.status).to.equal(400);
  });

  it('rejects missing filename', async () => {
    const r = await call(undefined);
    expect(r.status).to.equal(400);
  });
});

describe('CRITICAL #4 — NoSQL Injection in getUserSearch', () => {
  it('rejects non-string email (operator injection via query object)', async () => {
    // ?email[$ne]=x parses to { email: { '$ne': 'x' } }
    const req = { query: { email: { $ne: 'x' } } };
    let responded;
    const res = {
      status(code) {
        this._status = code;
        return this;
      },
      json(body) {
        responded = { status: this._status || 200, body };
      },
    };
    await userController.getUserSearch(req, res, () => {});
    expect(responded.status).to.equal(400);
  });

  it('rejects $regex injection attempt', async () => {
    const req = { query: { email: { $regex: '.*' } } };
    let responded;
    const res = {
      status(code) {
        this._status = code;
        return this;
      },
      json(body) {
        responded = { status: this._status || 200, body };
      },
    };
    await userController.getUserSearch(req, res, () => {});
    expect(responded.status).to.equal(400);
  });

  it('rejects malformed email strings', async () => {
    const req = { query: { email: 'not-an-email' } };
    let responded;
    const res = {
      status(code) {
        this._status = code;
        return this;
      },
      json(body) {
        responded = { status: this._status || 200, body };
      },
    };
    await userController.getUserSearch(req, res, () => {});
    expect(responded.status).to.equal(400);
  });

  it('wraps query value in $eq operator', async () => {
    const stub = sinon.stub(User, 'findOne').returns({ select: () => Promise.resolve(null) });
    const req = { query: { email: 'alice@example.com' } };
    const res = {
      status() {
        return this;
      },
      json() {},
    };
    await userController.getUserSearch(req, res, () => {});
    expect(stub.calledOnce).to.equal(true);
    const filter = stub.firstCall.args[0];
    expect(filter.email).to.have.property('$eq');
    expect(filter.email.$eq).to.be.a('string');
  });
});

// ===========================================================================
// HIGH
// ===========================================================================

describe('HIGH #5 — Prototype Pollution in mergePreferences', () => {
  const mergePreferences = (...a) => userTest.mergePreferences(...a);

  it('blocks __proto__ key', () => {
    const target = {};
    mergePreferences(target, JSON.parse('{"__proto__":{"polluted":"yes"}}'));
    expect({}.polluted).to.equal(undefined);
    expect(Object.prototype.polluted).to.equal(undefined);
  });

  it('blocks constructor.prototype key', () => {
    const target = {};
    mergePreferences(target, { constructor: { prototype: { polluted: 'yes' } } });
    expect({}.polluted).to.equal(undefined);
  });

  it('blocks prototype key', () => {
    const target = {};
    mergePreferences(target, { prototype: { polluted: 'yes' } });
    expect(target.prototype).to.equal(undefined);
  });

  it('blocks nested __proto__ pollution', () => {
    const target = { theme: {} };
    mergePreferences(target, JSON.parse('{"theme":{"__proto__":{"polluted":"yes"}}}'));
    expect({}.polluted).to.equal(undefined);
  });

  it('still merges legitimate nested preferences', () => {
    const target = { theme: { color: 'blue' } };
    mergePreferences(target, { theme: { mode: 'dark' }, lang: 'en' });
    expect(target.theme.color).to.equal('blue');
    expect(target.theme.mode).to.equal('dark');
    expect(target.lang).to.equal('en');
  });

  it('handles null and non-object sources safely', () => {
    expect(() => mergePreferences({}, null)).to.not.throw();
    expect(() => mergePreferences({}, 'string')).to.not.throw();
    expect(() => mergePreferences({}, 123)).to.not.throw();
  });
});

describe('HIGH #6 — Rate limit on POST /signup', () => {
  it('has a rate-limit middleware before the signup handler', () => {
    const layer = app.router.stack.find((l) => l.route && l.route.path === '/signup' && l.route.methods.post);
    expect(layer, 'POST /signup route not found').to.exist;
    // express-rate-limit middleware exposes a `resetKey` method on the handler
    const hasLimiter = layer.route.stack.some((s) => typeof s.handle?.resetKey === 'function');
    expect(hasLimiter, 'POST /signup is missing a rate limiter').to.equal(true);
  });
});

describe('HIGH #7 — Timing Attack on API key comparison', () => {
  const safeStringEqual = (...a) => userTest.safeStringEqual(...a);

  it('returns true for equal strings', () => {
    expect(safeStringEqual('secret-key-123', 'secret-key-123')).to.equal(true);
  });

  it('returns false for unequal strings of same length', () => {
    expect(safeStringEqual('secret-key-123', 'secret-key-124')).to.equal(false);
  });

  it('returns false for unequal strings of different length (no early-exit leak)', () => {
    expect(safeStringEqual('short', 'much-longer-string')).to.equal(false);
  });

  it('does not throw on length mismatch', () => {
    // Raw timingSafeEqual throws on length mismatch; our wrapper hashes first
    expect(() => safeStringEqual('a', 'bb')).to.not.throw();
  });

  it('handler rejects non-string apiKey', async () => {
    const req = { body: { apiKey: { $ne: null } }, user: { id: 'x' } };
    let responded;
    const res = {
      status(code) {
        this._status = code;
        return this;
      },
      json(body) {
        responded = { status: this._status || 200, body };
      },
    };
    await userController.postVerifyApiKey(req, res, () => {});
    expect(responded.status).to.equal(400);
  });
});

// ===========================================================================
// MEDIUM
// ===========================================================================

describe('MEDIUM #8 — Open Redirect in OAuth callbacks', () => {
  it('all OAuth callback routes use the shared validated handler', () => {
    const callbacks = app.router.stack.filter((l) => l.route && /^\/auth\/\w+\/callback$/.test(l.route.path));
    expect(callbacks.length).to.be.greaterThan(0);
    // The fix replaced 12 inline `res.redirect(req.session.returnTo)` handlers
    // with a single named `oauthSuccessRedirect`. Verify no callback has an
    // anonymous handler at the end of its stack.
    callbacks.forEach((layer) => {
      const last = layer.route.stack[layer.route.stack.length - 1];
      expect(last.name, `${layer.route.path} uses anonymous (unvalidated) redirect handler`).to.not.equal('<anonymous>');
    });
  });
});

describe('MEDIUM #9 — Session Fixation', () => {
  const secureLogin = (...a) => userTest.secureLogin(...a);

  it('calls session.regenerate before req.logIn', (done) => {
    const order = [];
    const req = {
      session: {
        returnTo: '/dashboard',
        regenerate(cb) {
          order.push('regenerate');
          cb(null);
        },
      },
      logIn(user, cb) {
        order.push('logIn');
        cb(null);
      },
    };
    secureLogin(req, { id: 'u1' }, (err) => {
      expect(err).to.not.exist;
      expect(order).to.deep.equal(['regenerate', 'logIn']);
      done();
    });
  });

  it('preserves returnTo and flash across regenerate', (done) => {
    const req = {
      session: {
        returnTo: '/dashboard',
        flash: { info: ['msg'] },
        regenerate(cb) {
          // Simulate express-session wiping the session object
          delete this.returnTo;
          delete this.flash;
          cb(null);
        },
      },
      logIn(user, cb) {
        cb(null);
      },
    };
    secureLogin(req, { id: 'u1' }, () => {
      expect(req.session.returnTo).to.equal('/dashboard');
      expect(req.session.flash).to.deep.equal({ info: ['msg'] });
      done();
    });
  });

  it('propagates regenerate errors', (done) => {
    const req = {
      session: {
        regenerate(cb) {
          cb(new Error('store down'));
        },
      },
      logIn: sinon.spy(),
    };
    secureLogin(req, {}, (err) => {
      expect(err).to.be.an('error');
      expect(req.logIn.called).to.equal(false);
      done();
    });
  });
});

describe('MEDIUM #10 — Magic-link token reuse', () => {
  it('clears loginToken after successful verification', async () => {
    const user = {
      loginToken: 'abc',
      loginExpires: Date.now() + 900000,
      loginIpHash: 'h',
      emailVerified: false,
      verifyTokenAndIp: () => true,
      save: sinon.stub().resolves(),
    };
    sinon.stub(User, 'findOne').resolves(user);

    const req = {
      user: null,
      params: { token: 'a'.repeat(64) },
      ip: '1.2.3.4',
      session: { regenerate: (cb) => cb(null), returnTo: '/' },
      logIn: (u, cb) => cb(null),
      flash: () => {},
    };
    const res = { redirect: () => {} };
    await userController.getLoginByEmail(req, res, () => {});

    expect(user.loginToken).to.equal(undefined);
    expect(user.loginExpires).to.equal(undefined);
    expect(user.loginIpHash).to.equal(undefined);
    expect(user.save.called).to.equal(true);
  });
});

describe('MEDIUM #11 — postReset Referrer bug & token clearing', () => {
  it('does not crash when user is null (invalid token)', async () => {
    sinon.stub(User, 'findOne').resolves(null);
    const req = {
      body: { password: 'Password123', confirm: 'Password123' },
      params: { token: 'a'.repeat(64) },
      ip: '1.2.3.4',
      flash: () => {},
    };
    let redirected;
    const res = {
      redirect: (loc) => {
        redirected = loc;
      },
    };
    let errored = false;
    await userController.postReset(req, res, () => {
      errored = true;
    });
    expect(errored, 'handler should not pass error to next() when user is null').to.equal(false);
    expect(redirected).to.equal('/forgot');
  });

  it('clears passwordResetToken after successful reset', async () => {
    const user = {
      passwordResetToken: 'abc',
      passwordResetExpires: Date.now() + 900000,
      passwordResetIpHash: 'h',
      email: 'x@example.com',
      verifyTokenAndIp: () => true,
      save: sinon.stub().resolves(),
    };
    sinon.stub(User, 'findOne').resolves(user);
    const nodemailerConfig = require('../config/nodemailer');
    sinon.stub(nodemailerConfig, 'sendMail').resolves();

    const req = {
      body: { password: 'Password123', confirm: 'Password123' },
      params: { token: 'a'.repeat(64) },
      ip: '1.2.3.4',
      flash: () => {},
    };
    const res = { redirect: () => {} };
    await userController.postReset(req, res, () => {});

    expect(user.passwordResetToken).to.equal(undefined);
    expect(user.passwordResetExpires).to.equal(undefined);
    expect(user.passwordResetIpHash).to.equal(undefined);
  });
});

// ===========================================================================
// LOW
// ===========================================================================

describe('LOW #12 — .env loading (not .env.example)', () => {
  it('app.js loads .env, never .env.example', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'app.js'), 'utf8');
    expect(src).to.match(/loadEnvFile\(['"]\.env['"]\)/);
    expect(src).to.not.match(/loadEnvFile\(['"]\.env\.example['"]\)/);
  });
});

describe('LOW #13 — Upload file-type allowlist', () => {
  it('defines a non-empty MIME allowlist', () => {
    expect(apiTest.ALLOWED_UPLOAD_MIMES.size).to.be.greaterThan(0);
  });

  it('does not allow executable/script MIME types', () => {
    const dangerous = [
      'application/x-sh',
      'application/x-msdownload',
      'application/x-executable',
      'text/html',
      'application/javascript',
      'image/svg+xml', // can contain scripts
    ];
    dangerous.forEach((m) => {
      expect(apiTest.ALLOWED_UPLOAD_MIMES.has(m), `${m} should NOT be allowed`).to.equal(false);
    });
  });

  it('does not allow dangerous extensions', () => {
    const dangerous = ['.sh', '.exe', '.bat', '.php', '.js', '.html', '.svg'];
    dangerous.forEach((e) => {
      expect(apiTest.ALLOWED_UPLOAD_EXTS.has(e), `${e} should NOT be allowed`).to.equal(false);
    });
  });
});

describe('LOW #14 — Security headers via helmet', () => {
  it('sets X-Content-Type-Options: nosniff', async () => {
    const res = await request(app).get('/');
    expect(res.headers['x-content-type-options']).to.equal('nosniff');
  });

  it('removes X-Powered-By', async () => {
    const res = await request(app).get('/');
    expect(res.headers['x-powered-by']).to.equal(undefined);
  });

  it('sets X-Frame-Options', async () => {
    const res = await request(app).get('/');
    expect(res.headers['x-frame-options']).to.match(/SAMEORIGIN/i);
  });
});

describe('LOW #15 — State-changing routes use POST', () => {
  it('GET /logout is no longer routed', () => {
    const getLogout = app.router.stack.find((l) => l.route && l.route.path === '/logout' && l.route.methods.get);
    expect(getLogout, 'GET /logout should not exist').to.not.exist;
  });

  it('POST /logout is routed', () => {
    const postLogout = app.router.stack.find((l) => l.route && l.route.path === '/logout' && l.route.methods.post);
    expect(postLogout).to.exist;
  });

  it('GET /account/unlink/:provider is no longer routed', () => {
    const getUnlink = app.router.stack.find((l) => l.route && l.route.path === '/account/unlink/:provider' && l.route.methods.get);
    expect(getUnlink, 'GET /account/unlink/:provider should not exist').to.not.exist;
  });

  it('POST /account/unlink/:provider is routed', () => {
    const postUnlink = app.router.stack.find((l) => l.route && l.route.path === '/account/unlink/:provider' && l.route.methods.post);
    expect(postUnlink).to.exist;
  });
});

describe('LOW #16 — Rate limit on /account/search', () => {
  it('has a rate-limit middleware before the search handler', () => {
    const layer = app.router.stack.find((l) => l.route && l.route.path === '/account/search' && l.route.methods.get);
    expect(layer, 'GET /account/search route not found').to.exist;
    const hasLimiter = layer.route.stack.some((s) => typeof s.handle?.resetKey === 'function');
    expect(hasLimiter, '/account/search is missing a rate limiter').to.equal(true);
  });
});
