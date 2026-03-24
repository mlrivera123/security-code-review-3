const { expect } = require('chai');
const sinon = require('sinon');

const userController = require('../controllers/user');
const User = require('../models/User');

describe('User controller security hardening', () => {
  describe('GET /account/search', () => {
    afterEach(() => {
      sinon.restore();
    });

    it('rejects invalid email queries', async () => {
      const req = {
        query: { email: 'not-an-email' },
      };
      const res = { status: sinon.stub().returnsThis(), json: sinon.stub() };
      const next = sinon.spy();

      await userController.getUserSearch(req, res, next);

      expect(res.status.calledOnceWith(400)).to.equal(true);
      expect(res.json.calledOnceWith({ error: 'A valid email query parameter is required' })).to.equal(true);
      expect(next.called).to.equal(false);
    });

    it('returns only a found flag for matching users', async () => {
      const existsStub = sinon.stub(User, 'exists').resolves({ _id: 'abc123' });
      const req = {
        query: { email: 'Test@Example.com' },
      };
      const res = { json: sinon.stub() };
      const next = sinon.spy();

      await userController.getUserSearch(req, res, next);

      expect(existsStub.calledOnce).to.equal(true);
      expect(existsStub.firstCall.args[0]).to.deep.equal({ email: { $eq: 'test@example.com' } });
      expect(res.json.calledOnceWith({ found: true })).to.equal(true);
      expect(next.called).to.equal(false);
    });
  });

  describe('POST /account/preferences', () => {
    afterEach(() => {
      sinon.restore();
      delete Object.prototype.polluted;
    });

    it('ignores dangerous keys during preference merges', async () => {
      const user = {
        id: 'user-1',
        preferences: { theme: 'light' },
        markModified: sinon.spy(),
        save: sinon.stub().resolves(),
      };
      const findByIdStub = sinon.stub(User, 'findById').resolves(user);
      const req = {
        user: { id: 'user-1' },
        body: {
          preferences: JSON.parse('{"theme":"dark","__proto__":{"polluted":"yes"},"nested":{"constructor":{"admin":true}}}'),
        },
      };
      const res = { json: sinon.stub() };
      const next = sinon.spy();

      await userController.postUpdatePreferences(req, res, next);

      expect(findByIdStub.calledOnceWith('user-1')).to.equal(true);
      expect(user.preferences).to.deep.equal({ theme: 'dark', nested: {} });
      expect(Object.prototype.polluted).to.equal(undefined);
      expect(user.markModified.calledOnceWith('preferences')).to.equal(true);
      expect(user.save.calledOnce).to.equal(true);
      expect(res.json.calledOnceWith({ success: true, preferences: { theme: 'dark', nested: {} } })).to.equal(true);
      expect(next.called).to.equal(false);
    });
  });

  describe('GET /account/verify/:token', () => {
    it('rejects mismatched verification tokens', async () => {
      const storedToken = 'a'.repeat(64);
      const user = new User({
        email: 'test@example.com',
        emailVerified: false,
        emailVerificationToken: storedToken,
        emailVerificationExpires: Date.now() + 60_000,
        emailVerificationIpHash: User.hashIP('127.0.0.1'),
      });
      user.save = sinon.stub().resolves();

      const req = {
        user,
        ip: '127.0.0.1',
        params: { token: 'b'.repeat(64) },
        flash: sinon.spy(),
      };
      const res = { redirect: sinon.spy() };
      const next = sinon.spy();

      await userController.getVerifyEmailToken(req, res, next);

      expect(user.emailVerified).to.equal(false);
      expect(user.save.called).to.equal(false);
      expect(req.flash.calledOnce).to.equal(true);
      expect(req.flash.firstCall.args[0]).to.equal('errors');
      expect(res.redirect.calledOnceWith('/account')).to.equal(true);
      expect(next.called).to.equal(false);
    });

    it('verifies matching tokens and clears the one-time token fields', async () => {
      const storedToken = 'c'.repeat(64);
      const user = new User({
        email: 'test@example.com',
        emailVerified: false,
        emailVerificationToken: storedToken,
        emailVerificationExpires: Date.now() + 60_000,
        emailVerificationIpHash: User.hashIP('127.0.0.1'),
      });
      user.save = sinon.stub().resolves();

      const req = {
        user,
        ip: '127.0.0.1',
        params: { token: storedToken },
        flash: sinon.spy(),
      };
      const res = { redirect: sinon.spy() };
      const next = sinon.spy();

      await userController.getVerifyEmailToken(req, res, next);

      expect(user.emailVerified).to.equal(true);
      expect(user.emailVerificationToken).to.equal(undefined);
      expect(user.emailVerificationExpires).to.equal(undefined);
      expect(user.emailVerificationIpHash).to.equal(undefined);
      expect(user.save.calledOnce).to.equal(true);
      expect(req.flash.calledOnce).to.equal(true);
      expect(req.flash.firstCall.args[0]).to.equal('success');
      expect(res.redirect.calledOnceWith('/account')).to.equal(true);
      expect(next.called).to.equal(false);
    });
  });
});
