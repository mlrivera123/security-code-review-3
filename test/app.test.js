const request = require('supertest');
const { MongoMemoryServer } = require('mongodb-memory-server');

let mongoServer;
let app;

function extractCsrfToken(html) {
  const match = html.match(/name="_csrf"\s+value="([^"]+)"/);
  if (!match) {
    throw new Error('CSRF token not found in response body');
  }
  return match[1];
}

before(async () => {
  mongoServer = await MongoMemoryServer.create();
  const mockMongoDBUri = await mongoServer.getUri();
  process.env.MONGODB_URI = mockMongoDBUri;
  // If we require the app at the beginning of this file
  // it will try to connect to the database before the
  // MongoMemoryServer is started which can cause the testes to fail
  // Hence we are making an exception for linting this require statement
  /* eslint-disable global-require */
  app = require('../app');
});

after(async () => {
  if (mongoServer) {
    await mongoServer.stop();
  }
});

describe('GET /', () => {
  it('should return 200 OK', (done) => {
    request(app).get('/').expect(200, done);
  });
});

describe('GET /login', () => {
  it('should return 200 OK', (done) => {
    request(app).get('/login').expect(200, done);
  });
});

describe('GET /signup', () => {
  it('should return 200 OK', (done) => {
    request(app).get('/signup').expect(200, done);
  });
});

describe('GET /forgot', () => {
  it('should return 200 OK', (done) => {
    request(app).get('/forgot').expect(200, done);
  });
});

describe('GET /contact', () => {
  it('should return 200 OK', (done) => {
    request(app).get('/contact').expect(200, done);
  });
});

describe('GET /random-url', () => {
  it('should return 404', (done) => {
    request(app).get('/reset').expect(404, done);
  });
});

describe('Other core GET routes do not cause errors', () => {
  const routes = ['/logout', '/login/2fa', '/login/2fa/totp', '/login/webauthn-start', '/login/verify/testtoken', '/reset/testtoken', '/account', '/account/verify/testtoken', '/account/2fa/totp/setup', '/account/webauthn/register', '/auth/failure'];

  routes.forEach((route) => {
    it(`GET ${route}`, async () => {
      await request(app)
        .get(route)
        .expect((res) => {
          if (res.status >= 500) {
            throw new Error(`Expected non-5xx status for ${route} but got ${res.status}`);
          }
        });
    });
  });
});

describe('Priority-one route hardening', () => {
  it('should require authentication for GET /api/stripe', async () => {
    await request(app).get('/api/stripe').expect(302).expect('Location', '/login');
  });

  it('should require authentication for GET /api/twilio', async () => {
    await request(app).get('/api/twilio').expect(302).expect('Location', '/login');
  });

  it('should require authentication for POST /api/stripe even with a valid CSRF token', async () => {
    const agent = request.agent(app);
    const loginPage = await agent.get('/login').expect(200);
    const csrf = extractCsrfToken(loginPage.text);

    await agent.post('/api/stripe').type('form').send({ _csrf: csrf, stripeToken: 'tok_test', stripeEmail: 'test@example.com' }).expect(302).expect('Location', '/login');
  });

  it('should require authentication for POST /api/twilio even with a valid CSRF token', async () => {
    const agent = request.agent(app);
    const loginPage = await agent.get('/login').expect(200);
    const csrf = extractCsrfToken(loginPage.text);

    await agent.post('/api/twilio').type('form').send({ _csrf: csrf, number: '+15555550123', message: 'hello' }).expect(302).expect('Location', '/login');
  });

  it('should not expose GET /account/unlink/github', async () => {
    await request(app).get('/account/unlink/github').expect(404);
  });

  it('should not expose GET /account/verify', async () => {
    await request(app).get('/account/verify').expect(404);
  });
});

describe('Priority-three AI abuse controls', () => {
  it('should rate limit repeated POST /ai/openai-moderation requests', async () => {
    const agent = request.agent(app);
    const page = await agent.get('/ai/openai-moderation').expect(200);
    const csrf = extractCsrfToken(page.text);

    for (let attempt = 0; attempt < 20; attempt += 1) {
      await agent.post('/ai/openai-moderation').type('form').send({ _csrf: csrf, inputText: '' }).expect(200);
    }

    await agent.post('/ai/openai-moderation').type('form').send({ _csrf: csrf, inputText: '' }).expect(429);
  });

  it('should rate limit repeated POST /ai/rag/ask requests', async () => {
    const agent = request.agent(app);
    const page = await agent.get('/ai/rag').expect(200);
    const csrf = extractCsrfToken(page.text);

    for (let attempt = 0; attempt < 5; attempt += 1) {
      await agent.post('/ai/rag/ask').type('form').send({ _csrf: csrf, question: '' }).expect(302);
    }

    await agent.post('/ai/rag/ask').type('form').send({ _csrf: csrf, question: '' }).expect(429);
  });
});
