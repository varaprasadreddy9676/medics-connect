import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { arch, cpus, release, tmpdir, totalmem } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const consoleOrigin = 'https://localhost:8448';
const authority = 'https://localhost:8543';
const realm = '/realms/device-connect/';
const allowedOrigins = new Set([consoleOrigin, authority]);
const [variant, output, ...extra] = process.argv.slice(2);
const v2 = variant === '--v2';
const measure = output !== undefined;
if ((variant !== undefined && !v2) || (measure && (!path.isAbsolute(output) || extra.length !== 0)))
  throw Error('Use the V2 fixture with an optional absolute path to a new timing report.');
const view = v2 ? 'Capture review' : 'Technical review';
if (process.platform !== 'linux') throw Error('The web console proof requires the isolated Linux browser runner.');

async function withOperator(label, viewport, task) {
  const home = await mkdtemp(path.join(tmpdir(), 'dc-web-browser-'));
  let context;
  try {
    const db = path.join(home, '.pki/nssdb');
    await mkdir(db, { recursive: true });
    execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${db}`], { stdio: 'ignore' });
    execFileSync('certutil', ['-A', '-n', 'Device Connect synthetic TLS CA', '-t', 'C,,', '-d', `sql:${db}`,
      '-i', path.join(root, '.dev/pki/tls-ca.pem')], { stdio: 'ignore' });
    context = await chromium.launchPersistentContext(path.join(home, 'profile'), {
      headless: true, viewport, env: { ...process.env, HOME: home },
      args: ['--disable-background-networking', '--disable-component-update'],
    });
    await context.route('**/*', route => allowedOrigins.has(new URL(route.request().url()).origin)
      ? route.continue() : route.abort());
    const page = context.pages()[0];
    const observed = [];
    const knownPath = path => path === '/' || path === '/runtime-config.json' ||
      path.startsWith(realm + 'protocol/openid-connect/') || path.startsWith(realm + 'login-actions/') ||
      path.startsWith('/api/v1/') || path.startsWith('/api/v2/');
    page.on('response', response => {
      const url = new URL(response.url());
      if (allowedOrigins.has(url.origin) && knownPath(url.pathname)) {
        observed.push(`${response.status()} ${url.origin}${url.pathname}`);
      }
    });
    page.on('requestfailed', request => {
      const url = new URL(request.url());
      if (allowedOrigins.has(url.origin) && knownPath(url.pathname)) {
        observed.push(`failed ${url.origin}${url.pathname}`);
      }
    });
    await page.addInitScript(() => {
      window.addEventListener('securitypolicyviolation', ({ effectiveDirective }) => {
        if (/^[a-z-]{1,48}$/.test(effectiveDirective)) {
          console.info('fixture-csp-' + effectiveDirective);
        }
      });
    });
    page.on('console', message => {
      if (/^fixture-csp-[a-z-]{1,48}$/.test(message.text())) observed.push(message.text());
    });
    page.on('pageerror', error => observed.push(`Page exception ${error.name}`));
    const password = (await readFile(path.join(root, `.dev/auth/operator-${label}-password`), 'utf8')).trim();
    try {
      await page.goto(consoleOrigin, { waitUntil: 'domcontentloaded' });
      const signIn = page.getByRole('button', { name: 'Sign in', exact: true });
      await signIn.waitFor();
      const [authorizeRequest] = await Promise.all([page.waitForRequest(request => {
        const url = new URL(request.url());
        return url.origin === authority && url.pathname === realm + 'protocol/openid-connect/auth';
      }), signIn.click()]);
      const authorize = new URL(authorizeRequest.url());
      assert.equal(authorize.searchParams.get('client_id'), 'dc-web');
      assert.equal(authorize.searchParams.get('response_type'), 'code');
      assert.equal(authorize.searchParams.get('code_challenge_method'), 'S256');
      assert.ok(authorize.searchParams.get('code_challenge'));
      await page.waitForURL(url => url.origin === authority && url.pathname.startsWith(realm));
      await page.locator('#username').fill(`operator-${label}`);
      await page.locator('#password').fill(password);
      await page.locator('#kc-login').click();
      await page.getByRole('heading', { name: 'Operations', exact: true }).waitFor();
      await page.getByLabel('V1 acquisition summary').waitFor();
      await page.getByRole('heading', { name: 'V2 capture commands', exact: true }).waitFor();
      await page.getByRole('heading', { name: 'V2 capture policy', exact: true }).waitFor();
      const relay = page.locator('section').filter({ has: page.getByRole('heading', { name: 'Relay outcomes', exact: true }) });
      await relay.getByText('Counts unavailable for this facility.', { exact: true }).waitFor();
    } catch (error) {
      const current = new URL(page.url());
      const isAccessDenied = await page.getByRole('heading', { name: 'Access unavailable', exact: true }).isVisible();
      const isIdentityError = await page.getByText('The console could not connect to its configured identity service.').isVisible();
      console.error(JSON.stringify({ browserOrigin: current.origin, browserPath: current.pathname,
        callbackCodePresent: current.searchParams.has('code'), callbackErrorPresent: current.searchParams.has('error'),
        isAccessDenied, isIdentityError, keycloakError: await page.locator('#kc-error-message').isVisible(),
        loginFieldsVisible: await page.locator('#username').isVisible(), observed: observed.slice(-22) }));
      throw error;
    }
    assert.equal(new URL(page.url()).origin, consoleOrigin);

    const storageContainsToken = await page.evaluate(() => [localStorage, sessionStorage].some(store =>
      Object.values(store).some(value => /"?access_token"?\s*:|eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\./.test(value))));
    assert.equal(storageContainsToken, false, 'Bearer tokens must remain in memory.');
    await task(page);
  } finally {
    if (context) await context.close();
    await rm(home, { recursive: true, force: true });
  }
}

async function measureNavigation(page) {
  await page.evaluate(() => {
    if (PerformanceObserver.supportedEntryTypes.includes('longtask')) {
      const tasks = [];
      const observer = new PerformanceObserver(list => tasks.push(...list.getEntries().map(entry => entry.duration)));
      observer.observe({ type: 'longtask' });
      window.__dcMeasureLongTasks = tasks;
    }
  });
  async function navigate(name, ready) {
    const started = performance.now();
    await page.getByRole('link', { name, exact: true }).click();
    await page.getByRole('heading', { name, exact: true }).waitFor();
    await ready.waitFor();
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(resolve)));
    return performance.now() - started;
  }
  const evidence = page.locator('.selector-list button').first();
  const acquisition = page.getByLabel('V1 acquisition summary');
  const firstReviewMs = await navigate(view, evidence);
  const firstReturnMs = await navigate('Operations', acquisition);
  const captureReview = [];
  const operations = [];
  for (let sample = 0; sample < 30; sample++) {
    captureReview.push(await navigate(view, evidence));
    operations.push(await navigate('Operations', acquisition));
  }
  function summarize(samples) {
    const sorted = [...samples].sort((a, b) => a - b);
    const quantile = q => Number(sorted[Math.ceil(sorted.length * q) - 1].toFixed(1));
    return { count: sorted.length, p50Ms: quantile(.5), p95Ms: quantile(.95), p99Ms: quantile(.99),
      valuesMs: samples.map(value => Number(value.toFixed(1))) };
  }
  const renderer = await page.evaluate(() => ({
    browser: navigator.userAgent,
    longTasksMs: window.__dcMeasureLongTasks ?? null,
  }));
  const report = {
    fixture: 'KEYCLOAK_AUTHENTICATED_SYNTHETIC_CONSOLE',
    host: { release: release(), architecture: arch(), cpuCount: cpus().length, totalMemoryBytes: totalmem() },
    sourceCommit: process.env.GITHUB_SHA ?? null,
    browser: renderer.browser,
    viewport: page.viewportSize(),
    timingBoundary: 'Playwright action through heading and real content visibility and the next animation frame',
    firstReviewMs, firstReturnMs,
    warmedCaptureReview: summarize(captureReview), warmedOperations: summarize(operations),
    longTasksMs: renderer.longTasksMs,
  };
  await writeFile(output, JSON.stringify(report, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
}

let reviewId;
const desktop = measure ? { width: 1920, height: 1080 } : { width: 1440, height: 950 };
await withOperator('a', desktop, async page => {
  if (measure) await measureNavigation(page);
  await page.getByRole('link', { name: view, exact: true }).click();
  const record = page.locator('.selector-list button').first();
  await record.waitFor();
  reviewId = await record.locator('small').textContent();
  assert.match(reviewId, /^[0-9a-f-]{36}$/);
  await record.click();
  await page.getByText('Payload SHA-256', { exact: true }).waitFor();
  if (v2) {
    await page.getByRole('button', { name: 'Evaluate policy', exact: true }).click();
    await page.getByText('No approved policy', { exact: true }).waitFor();
  }
  await page.getByRole('button', { name: 'Switch to dark theme' }).click();
  assert.equal(await page.locator('.workspace').getAttribute('data-theme'), 'dark');

  await page.getByRole('link', { name: 'Delivery', exact: true }).click();
  await page.getByRole('textbox', { name: 'Delivery event ID' }).fill('invalid-event');
  assert.equal(await page.getByRole('button', { name: 'Look up' }).isEnabled(), false);
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).waitFor();
  assert.equal(await page.getByText(reviewId, { exact: true }).count(), 0);
});
await withOperator('b', { width: 390, height: 844 }, async page => {
  const health = await page.getByLabel('V1 acquisition summary').boundingBox();
  assert.ok(health && health.width <= 390);
  const viewportFits = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
  assert.equal(viewportFits, true, 'The mobile workspace must fit its viewport.');
  await page.getByRole('link', { name: view, exact: true }).click();
  await page.getByText(v2 ? 'No capture evidence recorded.' : 'No acquisitions to review.', { exact: true }).waitFor();
  assert.equal(await page.getByText(reviewId, { exact: true }).count(), 0);
});
console.log('PASS real PKCE browser login, facility isolation, desktop and mobile operations, evidence, theme, validation, and sign-out');
