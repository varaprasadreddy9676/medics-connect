import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright';

const origin = 'https://relay-fixture-receiver:8467';
const folder = process.argv[2];
if (process.platform !== 'linux' || process.argv.length !== 3 || !path.isAbsolute(folder ?? '')) {
  throw Error('Supply the absolute synthetic operator bundle directory on the private Linux browser runner.');
}
const certificatePath = path.join(folder, 'site-ca.cer');
const siteRoot = new X509Certificate(await readFile(certificatePath));
const nodeRoot = process.env.NODE_EXTRA_CA_CERTS;
if (!nodeRoot || new X509Certificate(await readFile(nodeRoot)).fingerprint256 !== siteRoot.fingerprint256) {
  throw Error('Start Node with NODE_EXTRA_CA_CERTS pointing to the PEM encoding of the exact fixture site CA.');
}

const home = await mkdtemp(path.join(tmpdir(), 'dc-relay-ui-'));
let context;
try {
  const db = path.join(home, '.pki/nssdb');
  await mkdir(db, { recursive: true });
  execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${db}`], { stdio: 'ignore' });
  execFileSync('certutil', ['-A', '-n', 'Synthetic private receiving site', '-t', 'C,,', '-d', `sql:${db}`,
    '-i', certificatePath], { stdio: 'ignore' });
  context = await chromium.launchPersistentContext(path.join(home, 'profile'), {
    headless: true, viewport: { width: 1120, height: 760 },
    env: { ...process.env, HOME: home },
    clientCertificates: [{ origin, pfxPath: path.join(folder, 'operator.pfx'),
      passphrase: (await readFile(path.join(folder, 'operator.password'), 'utf8')).trimEnd() }],
    args: ['--disable-background-networking', '--disable-component-update'],
  });
  await context.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  const page = context.pages()[0];
  page.setDefaultTimeout(10000);
  const shown = await page.goto(origin + '/workspace', { waitUntil: 'domcontentloaded' });
  assert.equal(shown.status(), 200);
  await page.getByRole('heading', { name: 'Relay receiving workspace' }).waitFor();
  assert.equal(await page.getByRole('status').innerText(), 'Staged for review');
  assert.deepEqual(await page.locator('tbody .value').allTextContents(), ['15.0', '16.00']);
  assert.ok((await page.locator('body').evaluate(element => getComputedStyle(element.ownerDocument.documentElement).backgroundColor)) === 'rgb(246, 243, 238)');
  assert.match(shown.headers()['content-security-policy'], /frame-ancestors 'none'/);

  const hidden = page.locator('form input[type=hidden]');
  const name = await hidden.getAttribute('name');
  assert.ok(name);
  const token = await hidden.inputValue();
  assert.ok(token);
  const wrongOrigin = await context.request.post(origin + '/workspace/save', {
    headers: { Origin: 'https://cross-origin.invalid' }, form: { [name]: token }, maxRedirects: 0,
  });
  assert.equal(wrongOrigin.status(), 403);
  const missingToken = await context.request.post(origin + '/workspace/save', {
    headers: { Origin: origin }, form: { invalid: 'proof' }, maxRedirects: 0,
  });
  assert.equal(missingToken.status(), 403);
  await page.reload({ waitUntil: 'domcontentloaded' });
  assert.equal(await page.getByRole('status').innerText(), 'Staged for review');

  const saved = page.waitForResponse(response => response.url() === origin + '/workspace/save' &&
    response.request().method() === 'POST');
  await page.getByRole('button', { name: 'Save result' }).click();
  assert.equal((await saved).status(), 303);
  await page.getByText('Application committed', { exact: true }).waitFor();
  const receipt = await page.locator('.action code').innerText();
  assert.match(receipt, /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
  await page.setViewportSize({ width: 390, height: 740 });
  await page.reload({ waitUntil: 'domcontentloaded' });
  assert.equal(await page.locator('.action code').innerText(), receipt);
  assert.equal(await page.getByRole('button', { name: 'Save result' }).count(), 0);
  assert.ok(await page.locator('body').evaluate(element => element.scrollWidth <= window.innerWidth));
  console.log('PASS private receiver mTLS workspace, lexical evidence, CSRF refusal and durable browser Save.');
} finally {
  await context?.close();
  await rm(home, { recursive: true, force: true });
}
