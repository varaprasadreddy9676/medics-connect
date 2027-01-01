import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const origin = 'https://localhost:8448';
const authority = 'https://localhost:8543';
const endpoint = '/api/v2/capture-commands';
const validOrigins = new Set([origin, authority]);
const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
const messages = input[Symbol.asyncIterator]();
const request = JSON.parse((await messages.next()).value);
assert.equal(process.platform, 'linux');
const home = await mkdtemp(path.join(tmpdir(), 'dc-his-capture-'));
let browser;
try {
  const nss = path.join(home, '.pki/nssdb');
  await mkdir(nss, { recursive: true });
  execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${nss}`], { stdio: 'ignore' });
  execFileSync('certutil', ['-A', '-n', 'Synthetic fixture root', '-t', 'C,,', '-d', `sql:${nss}`,
    '-i', path.join(root, '.dev/pki/tls-ca.pem')], { stdio: 'ignore' });
  browser = await chromium.launchPersistentContext(path.join(home, 'profile'), {
    headless: true, env: { ...process.env, HOME: home },
    args: ['--disable-background-networking', '--disable-component-update'],
  });
  browser.setDefaultTimeout(12000);
  await browser.route('**/*', route => validOrigins.has(new URL(route.request().url()).origin)
    ? route.continue() : route.abort());
  const [page] = browser.pages();
  await page.goto(origin);
  const login = page.getByRole('button', { name: 'Sign in', exact: true });
  const [authorization] = await Promise.all([
    page.waitForRequest(r => r.url().startsWith(authority + '/realms/device-connect/protocol/openid-connect/auth?')),
    login.click(),
  ]);
  const oauth = new URL(authorization.url()).searchParams;
  assert.equal(oauth.get('client_id'), 'dc-web');
  assert.equal(oauth.get('code_challenge_method'), 'S256');
  await page.locator('#username').fill('operator-a');
  const password = (await readFile(path.join(root, '.dev/auth/operator-a-password'), 'utf8')).trim();
  await page.locator('#password').fill(password);
  await page.locator('#kc-login').click();
  await page.getByRole('link', { name: 'Reference HIS capture', exact: true }).click();
  await page.getByRole('heading', { name: 'Reference HIS capture', exact: true }).waitFor();

  for (const [label, field] of Object.entries({
    'Context ID': 'contextId', 'Issuance ID': 'issuanceId', 'Issuance version': 'contextVersion',
    'Assignment ID': 'assignmentId', 'Assignment generation': 'generation', 'Device session ID': 'deviceSessionId',
  })) await page.getByLabel(label, { exact: true }).fill(String(request[field]));

  async function action(label, method, target, status) {
    const [http] = await Promise.all([
      page.waitForResponse(response => {
        const url = new URL(response.url());
        return url.origin === origin && url.pathname === target && response.request().method() === method;
      }),
      page.getByRole('button', { name: label, exact: true }).click(),
    ]);
    assert.equal(http.status(), status);
    return http;
  }

  await page.getByLabel('Issuance version', { exact: true }).fill(String(request.contextVersion + 1));
  const denied = await action('Request capture', 'POST', endpoint, 422);
  assert.equal((await denied.json()).code, 'CAPTURE_AUTHORITY_NOT_VERIFIED');
  await page.getByLabel('Issuance version', { exact: true }).fill(String(request.contextVersion));
  // The actual upstream must commit before the browser loses its response.
  const captureRoute = new RegExp('^https://localhost:8448' + endpoint + '(?:[?].*)?$');
  let dropped;
  let fault = 'no committed response';
  await page.route(captureRoute, async route => {
    try {
      assert.equal(route.request().method(), 'POST');
      const response = await route.fetch({ maxRedirects: 0, maxRetries: 0 });
      assert.equal(response.status(), 201);
      dropped = {
        command: await response.json(),
        body: route.request().postDataJSON(),
        key: route.request().headers()['idempotency-key'],
      };
    } catch (error) {
      fault = /^[A-Z_]{1,64}$/.test(error?.code ?? '') ? error.code : 'fixture request failed';
    } finally {
      await route.abort('failed');
    }
  }, { times: 1 });
  await page.getByRole('button', { name: 'Request capture', exact: true }).click();
  await page.getByText('The command response is unavailable. Retry the same action to reconcile it.').waitFor();
  assert.ok(dropped?.key, `The response-loss fixture could not verify the committed response (${fault}).`);
  await page.getByRole('link', { name: 'Operations', exact: true }).click();
  await page.getByRole('heading', { name: 'Operations', exact: true }).waitFor();
  await page.getByRole('link', { name: 'Reference HIS capture', exact: true }).click();
  const frozen = page.getByLabel('Issuance ID', { exact: true });
  await frozen.waitFor();
  const retryButton = page.getByRole('button', { name: 'Retry exact request', exact: true });
  await retryButton.waitFor();
  assert.equal(await frozen.inputValue(), request.issuanceId);
  assert.ok(await frozen.isDisabled());
  assert.equal(await page.getByRole('button', { name: 'Request capture', exact: true }).count(), 0);

  const first = await action('Retry exact request', 'POST', endpoint, 200);
  const created = await first.json();
  assert.deepEqual(first.request().postDataJSON(), dropped.body);
  assert.equal(first.request().headers()['idempotency-key'], dropped.key);
  assert.deepEqual(created, dropped.command);
  assert.equal(created.state, 'REQUESTED');
  const status = page.getByRole('status', { name: 'Latest command state' });
  await status.getByText('Requested', { exact: true }).waitFor();
  const refreshed = await action('Refresh status', 'GET', `${endpoint}/${created.commandId}`, 200);
  assert.deepEqual(await refreshed.json(), { ...created, deadlineElapsed: false });
  const cancel = await action('Cancel request', 'POST', `${endpoint}/${created.commandId}/cancel`, 201);
  assert.deepEqual(cancel.request().postDataJSON(), { schemaVersion: '2.0', expectedVersion: created.version });
  const cancelled = await cancel.json();
  assert.equal(cancelled.commandId, created.commandId);
  assert.equal(cancelled.state, 'CANCELLED');
  assert.equal(cancelled.version, created.version + 1);
  await status.getByText('Cancelled', { exact: true }).waitFor();

  const second = await action('Request capture', 'POST', endpoint, 201);
  const command = await second.json();
  const body = second.request().postDataJSON();
  assert.notEqual(command.commandId, created.commandId);
  for (const [key, value] of Object.entries(request))
    if (key !== 'requestedDeadlineUtc') assert.equal(body[key], value);
  const idempotencyKey = second.request().headers()['idempotency-key'];
  assert.ok(idempotencyKey);
  // Only synthetic command metadata returns to the existing gateway fixture. Keep browser credentials in Chromium.
  process.stdout.write(JSON.stringify({ command, body, idempotencyKey, cancelledCommandId: cancelled.commandId }) + '\n');
  assert.equal((await messages.next()).value, 'verify-completion');
  const resultPath = `${endpoint}/${command.commandId}/result`;
  const beforeApproval = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === origin && url.pathname === resultPath && response.request().method() === 'GET';
  });
  const completed = await action('Refresh status', 'GET', `${endpoint}/${command.commandId}`, 200);
  assert.deepEqual(await completed.json(), { ...command, state: 'COMPLETED', version: 5, deadlineElapsed: false });
  await status.getByText('Completed', { exact: true }).waitFor();
  await status.getByText(command.commandId, { exact: true }).waitFor();
  const unavailable = await beforeApproval;
  assert.equal(unavailable.status(), 404);
  assert.equal((await unavailable.json()).code, 'NOT_FOUND');
  const result = page.getByRole('region', { name: 'Eligible capture result' });
  await result.getByText('No eligible result is available for this command yet.', { exact: true }).waitFor();
  assert.equal(await result.getByRole('table').count(), 0);
  process.stdout.write('unavailable\n');

  const { result: expected, artifact } = JSON.parse((await messages.next()).value);
  assert.equal(expected.commandId, command.commandId);
  const published = await action('Check eligible result', 'GET', resultPath, 200);
  assert.deepEqual(await published.json(), expected);
  await result.getByText('Eligible result available.', { exact: true }).waitFor();
  await result.getByText(expected.resultId, { exact: true }).waitFor();
  await result.getByText(expected.representationSha256, { exact: true }).waitFor();
  const observations = result.getByRole('table', { name: 'Original capture observations' });
  assert.equal(await observations.getByRole('row').count(), expected.observations.length + 1);
  for (const observation of expected.observations) {
    const row = observations.getByRole('row').filter({ has: page.getByRole('cell', {
      name: observation.sourceField, exact: true,
    }) });
    for (const value of [observation.laterality, observation.valueOriginal, observation.unitProfileDeclared ?? 'Unspecified']) {
      await row.getByRole('cell', { name: value, exact: true }).waitFor();
    }
  }
  if (artifact) {
    const previewPath = `${endpoint}/${command.commandId}/artifact-preview`;
    const loadPreview = result.getByRole('button', { name: 'Load artifact preview', exact: true });
    const until = Date.now() + 45000;
    let preview;
    do {
      const [response] = await Promise.all([page.waitForResponse(item => {
        const url = new URL(item.url());
        return url.origin === origin && url.pathname === previewPath && item.request().method() === 'GET';
      }), loadPreview.click()]);
      if (response.status() === 200) {
        preview = await response.json();
        break;
      }
      assert.equal(response.status(), 404);
      await page.getByText('An authorized artifact preview is unavailable.', { exact: true }).waitFor();
      await new Promise(resolve => setTimeout(resolve, 750));
    } while (Date.now() < until);
    assert.deepEqual(preview, { schemaVersion: '2.0', commandId: command.commandId, mediaType: 'text/plain', ...artifact });
    const original = result.locator('pre[aria-label="Original artifact text"]');
    await original.waitFor();
    assert.equal(await original.textContent(), artifact.text);
  }
  process.stdout.write('confirmed\n');
} finally {
  input.close();
  if (browser) await browser.close();
  await rm(home, { recursive: true, force: true });
}
