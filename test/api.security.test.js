const { expect } = require('chai');
const sinon = require('sinon');
const childProcess = require('node:child_process');
const dns = require('node:dns').promises;

process.env.STRIPE_SKEY ||= 'sk_test_dummy';
process.env.TWILIO_SID ||= 'AC00000000000000000000000000000000';
process.env.TWILIO_TOKEN ||= 'dummy-token';

const apiController = require('../controllers/api');

function createJsonResponse() {
  const res = {};
  res.status = sinon.stub().callsFake((code) => {
    res.statusCode = code;
    return res;
  });
  res.json = sinon.stub().returns(res);
  return res;
}

describe('API controller security hardening', () => {
  afterEach(() => {
    sinon.restore();
    delete global.fetch;
  });

  describe('GET /api/diagnostics', () => {
    it('rejects non-numeric ports to prevent command injection', () => {
      const execFileStub = sinon.stub(childProcess, 'execFile');
      const req = { query: { host: 'example.com', port: '80;curl attacker' } };
      const res = createJsonResponse();
      const next = sinon.spy();

      apiController.getDiagnostics(req, res, next);

      expect(execFileStub.called).to.equal(false);
      expect(res.status.calledOnceWith(400)).to.equal(true);
      expect(res.json.calledOnceWith({ error: 'Invalid port' })).to.equal(true);
      expect(next.called).to.equal(false);
    });

    it('uses execFile with validated arguments for safe probes', () => {
      const execFileStub = sinon.stub(childProcess, 'execFile').callsFake((command, args, options, callback) => {
        callback(null, '', 'Connection to example.com 443 port [tcp/https] succeeded!');
      });
      const req = { query: { host: 'example.com', port: '443' } };
      const res = createJsonResponse();
      const next = sinon.spy();

      apiController.getDiagnostics(req, res, next);

      expect(execFileStub.calledOnce).to.equal(true);
      expect(execFileStub.firstCall.args[0]).to.equal('nc');
      expect(execFileStub.firstCall.args[1]).to.deep.equal(['-zv', '-w', '3', 'example.com', '443']);
      expect(execFileStub.firstCall.args[2]).to.deep.equal({ timeout: 5000 });
      expect(res.json.calledOnce).to.equal(true);
      expect(res.json.firstCall.args[0]).to.deep.equal({
        host: 'example.com',
        port: '443',
        reachable: true,
        detail: 'Connection to example.com 443 port [tcp/https] succeeded!',
      });
      expect(next.called).to.equal(false);
    });
  });

  describe('GET /api/link-preview', () => {
    it('blocks localhost targets before making a fetch request', async () => {
      const lookupStub = sinon.stub(dns, 'lookup');
      global.fetch = sinon.stub();
      const req = { query: { url: 'http://localhost:3000/admin' } };
      const res = createJsonResponse();
      const next = sinon.spy();

      await apiController.getLinkPreview(req, res, next);

      expect(lookupStub.called).to.equal(false);
      expect(global.fetch.called).to.equal(false);
      expect(res.status.calledOnceWith(400)).to.equal(true);
      expect(res.json.calledOnceWith({ error: 'URL host is not allowed' })).to.equal(true);
      expect(next.called).to.equal(false);
    });

    it('blocks hostnames that resolve to private IP space', async () => {
      const lookupStub = sinon.stub(dns, 'lookup').resolves([{ address: '127.0.0.1', family: 4 }]);
      global.fetch = sinon.stub();
      const req = { query: { url: 'http://example.internal/resource' } };
      const res = createJsonResponse();
      const next = sinon.spy();

      await apiController.getLinkPreview(req, res, next);

      expect(lookupStub.calledOnceWith('example.internal', { all: true, verbatim: true })).to.equal(true);
      expect(global.fetch.called).to.equal(false);
      expect(res.status.calledOnceWith(400)).to.equal(true);
      expect(res.json.calledOnceWith({ error: 'URL host is not allowed' })).to.equal(true);
      expect(next.called).to.equal(false);
    });

    it('fetches public URLs with redirects disabled', async () => {
      sinon.stub(dns, 'lookup').resolves([{ address: '93.184.216.34', family: 4 }]);
      global.fetch = sinon.stub().resolves({
        ok: true,
        headers: { get: sinon.stub().withArgs('content-type').returns('text/html') },
        body: null,
        text: sinon.stub().resolves('<meta property="og:title" content="Example"><meta property="og:description" content="Public page">'),
      });
      const req = { query: { url: 'https://example.com/article' } };
      const res = createJsonResponse();
      const next = sinon.spy();

      await apiController.getLinkPreview(req, res, next);

      expect(global.fetch.calledOnce).to.equal(true);
      expect(global.fetch.firstCall.args[0]).to.equal('https://example.com/article');
      expect(global.fetch.firstCall.args[1].redirect).to.equal('error');
      expect(global.fetch.firstCall.args[1].headers).to.deep.equal({ 'User-Agent': 'HackathonStarter-LinkPreview/1.0' });
      expect(res.json.calledOnce).to.equal(true);
      expect(res.json.firstCall.args[0]).to.deep.equal({
        url: 'https://example.com/article',
        title: 'Example',
        description: 'Public page',
        contentType: 'text/html',
      });
      expect(next.called).to.equal(false);
    });
  });

  describe('GET /api/exports', () => {
    it('blocks traversal into sibling directories with matching prefixes', () => {
      const req = { query: { filename: '../exports_backup/secrets.json' } };
      const res = {
        status: sinon.stub().returnsThis(),
        send: sinon.stub(),
        download: sinon.stub(),
      };
      const next = sinon.spy();

      apiController.getExportFile(req, res, next);

      expect(res.status.calledOnceWith(403)).to.equal(true);
      expect(res.send.calledOnceWith('Access denied')).to.equal(true);
      expect(res.download.called).to.equal(false);
      expect(next.called).to.equal(false);
    });
  });
});
