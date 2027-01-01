import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright';

const origin = 'https://localhost:8457';
const [, , folder, mode] = process.argv;
if (process.platform !== 'linux' || process.argv.length !== 4 || !path.isAbsolute(folder ?? '') ||
    !['probe', 'save'].includes(mode)) throw Error('Supply the private Linux operator bundle and probe or save mode.');
const ca = path.join(folder, 'server-ca.cer');
const nodeRoot = process.env.NODE_EXTRA_CA_CERTS;
assert.ok(nodeRoot);
assert.equal(new X509Certificate(await readFile(ca)).fingerprint256,
  new X509Certificate(await readFile(nodeRoot)).fingerprint256);

const home = await mkdtemp(path.join(tmpdir(), 'dc-direct-ui-'));
let context;
try {
  const trust = path.join(home, '.pki/nssdb');
  await mkdir(trust, { recursive: true });
  execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${trust}`], { stdio: 'ignore' });
  execFileSync('certutil', ['-A', '-n', 'Device Connect synthetic TLS CA', '-t', 'C,,', '-d', `sql:${trust}`,
    '-i', ca], { stdio: 'ignore' });
  context = await chromium.launchPersistentContext(path.join(home, 'profile'), {
    headless: true, viewport: { width: 1120, height: 760 },
    env: { ...process.env, HOME: home },
    clientCertificates: [{ origin, pfxPath: path.join(folder, 'operator.pfx'),
      passphrase: (await readFile(path.join(folder, 'operator.password'), 'utf8')).trimEnd() }],
    args: ['--disable-background-networking', '--disable-component-update'],
  });
  await context.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  const page = context.pages()[0];
  page.setDefaultTimeout(9000);
  const shown = await page.goto(origin + '/workspace', { waitUntil: 'domcontentloaded' });
  assert.equal(shown.status(), 200);
  await page.getByRole('heading', { name: 'Direct receiving workspace', exact: true }).waitFor();
  assert.match(shown.headers()['content-security-policy'], /frame-ancestors 'none'/);
  const evidence = page.getByRole('region', { name: 'Delivery evidence', exact: true });
  if (mode === 'probe') {
    await evidence.getByText('Waiting for verified webhook', { exact: true }).waitFor();
    assert.equal(await page.getByRole('button', { name: 'Save result', exact: true }).count(), 0);
  } else {
    await evidence.getByText('Original result staged', { exact: true }).waitFor();
    await evidence.getByText('Awaiting Save', { exact: true }).waitFor();
    assert.deepEqual(await page.locator('tbody strong').allTextContents(), ['15.0', '16.00']);
    await page.getByText('TEST-ORDER-1001', { exact: true }).waitFor();
    assert.equal(await evidence.locator('code').count(), 0);
    const eventId = await page.locator('form input[name=eventId]').inputValue();
    const proof = page.locator('form input[type=hidden]:not([name=eventId])');
    const key = await proof.getAttribute('name');
    assert.ok(key);
    const token = await proof.inputValue();
    const wrongOrigin = await context.request.post(origin + '/workspace/save', {
      headers: { Origin: 'https://cross-origin.invalid' }, form: { [key]: token, eventId }, maxRedirects: 0,
    });
    assert.equal(wrongOrigin.status(), 403);
    const missingToken = await context.request.post(origin + '/workspace/save', {
      headers: { Origin: origin }, form: { eventId }, maxRedirects: 0,
    });
    assert.equal(missingToken.status(), 403);
    await page.reload({ waitUntil: 'domcontentloaded' });
    await evidence.getByText('Awaiting Save', { exact: true }).waitFor();

    const saved = page.waitForResponse(response => response.url() === origin + '/workspace/save' &&
      response.request().method() === 'POST');
    await page.getByRole('button', { name: 'Save result', exact: true }).click();
    const saveResponse = await saved;
    assert.equal(saveResponse.status(), 303, JSON.stringify({
      originMatches: (await saveResponse.request().headerValue('origin')) === origin,
      sameOriginRequest: (await saveResponse.request().headerValue('sec-fetch-site')) === 'same-origin',
    }));
    await evidence.getByText('Result committed', { exact: true }).waitFor();
    const receipt = await evidence.locator('code').innerText();
    assert.match(receipt, /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
    await page.setViewportSize({ width: 390, height: 740 });
    await page.reload({ waitUntil: 'domcontentloaded' });
    assert.equal(await evidence.locator('code').innerText(), receipt);
    assert.equal(await page.getByRole('button', { name: 'Save result', exact: true }).count(), 0);
    console.log(receipt);
  }
} finally {
  await context?.close();
  await rm(home, { recursive: true, force: true });
}
