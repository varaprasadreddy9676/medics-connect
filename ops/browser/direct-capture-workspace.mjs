import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm, stat } from 'node:fs/promises';
import { get } from 'node:https';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright';

const origin = 'https://localhost:8457';
const [, , operatorFolder, mode, publicationPath] = process.argv;
if (process.platform !== 'linux' || !path.isAbsolute(operatorFolder ?? '') ||
    !['probe', 'save', 'reject'].includes(mode) || (mode === 'probe' && process.argv.length !== 4) ||
    (mode !== 'probe' && (process.argv.length !== 5 || !path.isAbsolute(publicationPath ?? ''))))
  throw Error('Supply the absolute operator folder, probe, save or reject. Supply a publication file for save or reject.');

let publication;
if (mode !== 'probe') {
  const publicationStat = await stat(publicationPath);
  if (!publicationStat.isFile() || publicationStat.size < 1 || publicationStat.size > 262144)
    throw Error('The publication proof must be a regular bounded JSON file.');
  publication = JSON.parse(await readFile(publicationPath, 'utf8'));
  const uuid = value => typeof value === 'string' && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(value);
  if (!publication || publication.schemaVersion !== '2.0' || !uuid(publication.eventId) ||
      !uuid(publication.tenantId) || !uuid(publication.facilityId) || !uuid(publication.destinationId) ||
      !uuid(publication.resultId) || !uuid(publication.commandId) || !uuid(publication.rawId) ||
      publication.revision !== 1 || !/^[0-9a-f]{64}$/.test(publication.representationSha256 ?? ''))
    throw Error('The publication manifest schema, UUIDs, revision, or digest is invalid.');
}

const ca = path.join(operatorFolder, 'server-ca.cer');
const nodeRoot = process.env.NODE_EXTRA_CA_CERTS;
assert.ok(nodeRoot);
assert.equal(new X509Certificate(await readFile(ca)).fingerprint256,
  new X509Certificate(await readFile(nodeRoot)).fingerprint256);

const home = await mkdtemp(path.join(tmpdir(), 'dc-direct-capture-ui-'));
let context;
try {
  const trust = path.join(home, '.pki/nssdb');
  await mkdir(trust, { recursive: true });
  execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${trust}`], { stdio: 'ignore' });
  execFileSync('certutil', ['-A', '-n', 'Device Connect synthetic TLS CA', '-t', 'C,,', '-d', `sql:${trust}`,
    '-i', ca], { stdio: 'ignore' });
  const operatorPfx = await readFile(path.join(operatorFolder, 'operator.pfx'));
  const passphrase = (await readFile(path.join(operatorFolder, 'operator.password'), 'utf8')).trimEnd();
  context = await chromium.launchPersistentContext(path.join(home, 'profile'), {
    headless: true, viewport: { width: 1120, height: 760 },
    env: { ...process.env, HOME: home },
    clientCertificates: [{ origin, pfx: operatorPfx, passphrase }],
    args: ['--disable-background-networking', '--disable-component-update'],
  });
  await context.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  const page = context.pages()[0];
  page.setDefaultTimeout(15000);
  const approved = page.getByRole('link', { name: 'Approved result', exact: true });
  const workspaceUrl = origin + '/capture';
  const workspaceDeadline = Date.now() + 45000;
  let response;
  while (Date.now() < workspaceDeadline) {
    try {
      response = await page.goto(workspaceUrl, { waitUntil: 'domcontentloaded', timeout: 5000 });
    } catch (error) {
      if (!String(error).includes('net::ERR_CONNECTION_REFUSED')) throw error;
      response = undefined;
    }
    if (response && response.status() !== 503) {
      assert.equal(response.status(), 200);
      if (mode === 'probe' || await approved.count() > 0) break;
    }
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  if (mode === 'probe' && response?.status() !== 200) {
    const directStatus = await new Promise(resolve => {
      const request = get(workspaceUrl, { pfx: operatorPfx, passphrase, family: 4 }, reply => {
        reply.resume();
        resolve(reply.statusCode);
      });
      request.on('error', error => resolve(error.code ?? 'TLS_REQUEST_FAILED'));
      request.setTimeout(4000, () => request.destroy());
    });
    console.error('Direct capture HTTPS probe without the browser proxy:', directStatus);
  }
  assert.equal(response?.status(), 200, 'The direct workspace did not become available.');
  await page.getByRole('heading', { name: 'Direct capture workspace', exact: true }).waitFor();
  assert.match(response.headers()['content-security-policy'], /frame-ancestors 'none'/);

  if (mode === 'probe') {
    assert.equal(await page.getByRole('status').innerText(), 'Waiting for an approved result.');
    assert.equal(await page.getByRole('link', { name: 'Approved result', exact: true }).count(), 0);
    assert.equal(await page.getByRole('button', { name: 'Save result', exact: true }).count(), 0);
  } else {
    assert.equal(await approved.count(), 1, 'The exact approved event did not reach the workspace.');
    const href = await approved.getAttribute('href');
    assert.equal(href, `/capture/${publication.eventId}`);
    await approved.click();
    assert.equal(new URL(page.url()).pathname, href);
    await page.getByRole('heading', { name: 'Approved capture result', exact: true }).waitFor();
    await page.getByText(`Result ${publication.resultId} · revision ${publication.revision}`, { exact: true }).waitFor();
    assert.deepEqual(await page.locator('tbody strong').allTextContents(), ['15.0', '16.00']);

    const actionPath = `/capture/${publication.eventId}/${mode}`;
    const actionUrl = origin + actionPath;
    const actionName = mode === 'reject' ? 'Reject synthetic result' : 'Save result';
    const form = page.locator(`form[action="${actionPath}"]`);
    const hidden = form.locator('input[type=hidden]');
    assert.equal(await hidden.count(), 1);
    const tokenName = await hidden.getAttribute('name');
    const token = await hidden.inputValue();
    assert.ok(tokenName && token);
    const wrongOrigin = await context.request.post(actionUrl, {
      headers: { Origin: 'https://cross-origin.invalid' }, form: { [tokenName]: token }, maxRedirects: 0,
    });
    assert.equal(wrongOrigin.status(), 403);
    const missingCsrf = await context.request.post(actionUrl, {
      headers: { Origin: origin }, form: { invalid: 'missing-token' }, maxRedirects: 0,
    });
    assert.equal(missingCsrf.status(), 403);

    await page.reload({ waitUntil: 'domcontentloaded' });
    await page.getByRole('button', { name: actionName, exact: true }).waitFor();
    const saveToken = await hidden.inputValue();
    assert.ok(saveToken);
    const saved = page.waitForResponse(item => item.url() === actionUrl && item.request().method() === 'POST');
    await page.getByRole('button', { name: actionName, exact: true }).click();
    const saveResponse = await saved;
    assert.equal(saveResponse.status(), 303);
    assert.equal(await saveResponse.headerValue('location'), `/capture/${publication.eventId}`);
    await page.locator('p[role=status] code').waitFor();
    const receipt = await page.locator('p[role=status] code').innerText();
    assert.match(receipt, /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i);

    const replay = await context.request.post(actionUrl, {
      headers: { Origin: origin }, form: { [tokenName]: saveToken }, maxRedirects: 0,
    });
    assert.equal(replay.status(), 303);
    const opposite = await context.request.post(origin + `/capture/${publication.eventId}/${mode === 'reject' ? 'save' : 'reject'}`, {
      headers: { Origin: origin }, form: { [tokenName]: saveToken }, maxRedirects: 0,
    });
    assert.equal(opposite.status(), 409);
    await page.reload({ waitUntil: 'domcontentloaded' });
    const deadline = Date.now() + 60000;
    let accepted = false;
    while (Date.now() < deadline) {
      const status = await page.locator('p[role=status]').innerText();
      if (status.includes('held for review')) throw Error('The signed application receipt was held for review.');
      if (status.includes('Cloud accepted the signed application receipt')) {
        accepted = true;
        break;
      }
      await new Promise(resolve => setTimeout(resolve, 2000));
      await page.reload({ waitUntil: 'domcontentloaded' });
    }
    assert.equal(accepted, true, 'Cloud did not accept the signed application receipt before the deadline.');
    assert.equal(await page.locator('p[role=status] code').innerText(), receipt);
    assert.equal(await page.getByText('Application outcome: Rejected', { exact: true }).count(), mode === 'reject' ? 1 : 0);
    console.log(receipt);
  }
} finally {
  await context?.close();
  await rm(home, { recursive: true, force: true });
}
