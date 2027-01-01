import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

if (process.platform !== 'linux' || process.argv.length !== 2)
  throw Error('Run the Studio proof without arguments in the isolated Linux browser runner.');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const fixtureDir = path.join(root, '.dev/studio');
const fixture = JSON.parse(await readFile(path.join(fixtureDir, 'fixture.json'), 'utf8'));
const studio = '/api/v1/studio';
const versions = studio + '/profile-versions';
const consoleOrigin = 'https://localhost:8448';
const authority = 'https://localhost:8543';
const authPath = '/realms/device-connect/protocol/openid-connect/auth';
const origins = new Set([consoleOrigin, authority]);
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

async function responseFor(page, pathname, method) {
  return page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === consoleOrigin && url.pathname === pathname && response.request().method() === method;
  });
}

async function successful(responsePromise, status) {
  const response = await responsePromise;
  assert.equal(response.status(), status, `${response.request().method()} ${new URL(response.url()).pathname}`);
  return response.json();
}

async function withActor(role, run) {
  const account = fixture.accounts[role];
  const home = await mkdtemp(path.join(tmpdir(), 'dc-studio-browser-'));
  let context;
  let page;
  const diagnostics = [];
  try {
    const db = path.join(home, '.pki/nssdb');
    await mkdir(db, { recursive: true });
    execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${db}`], { stdio: 'ignore' });
    execFileSync('certutil', ['-A', '-n', 'Device Connect synthetic TLS CA', '-t', 'C,,', '-d', `sql:${db}`,
      '-i', path.join(root, '.dev/pki/tls-ca.pem')], { stdio: 'ignore' });
    context = await chromium.launchPersistentContext(path.join(home, 'profile'), {
      headless: true, viewport: { width: 1440, height: 980 }, env: { ...process.env, HOME: home },
      args: ['--disable-background-networking', '--disable-component-update'],
    });
    await context.route('**/*', route => origins.has(new URL(route.request().url()).origin)
      ? route.continue() : route.abort());

    page = context.pages()[0];
    page.setDefaultTimeout(30_000);
    let authorityResponse;
    page.on('response', response => {
      const url = new URL(response.url());
      if (url.origin === consoleOrigin && url.pathname === studio + '/authority' && response.request().method() === 'GET')
        authorityResponse = response;
      if (origins.has(url.origin) && !url.pathname.startsWith('/assets/'))
        diagnostics.push(`${response.status()} ${response.request().method()} ${url.pathname}`);
    });
    page.on('requestfailed', request => {
      const url = new URL(request.url());
      if (origins.has(url.origin)) diagnostics.push(`Request failed ${request.method()} ${url.pathname}`);
    });
    page.on('pageerror', error => diagnostics.push(`Page exception ${error.name}`));
    await page.goto(consoleOrigin, { waitUntil: 'domcontentloaded' });
    const signIn = page.getByRole('button', { name: 'Sign in', exact: true });
    await signIn.waitFor();
    const [login] = await Promise.all([page.waitForRequest(request => {
      const url = new URL(request.url());
      return url.origin === authority && url.pathname === authPath;
    }), signIn.click()]);
    const authorization = new URL(login.url());
    assert.equal(authorization.searchParams.get('client_id'), 'dc-web');
    assert.equal(authorization.searchParams.get('response_type'), 'code');
    assert.equal(authorization.searchParams.get('code_challenge_method'), 'S256');
    assert.ok(authorization.searchParams.get('code_challenge'));
    await page.locator('#username').fill(account.username);
    await page.locator('#password').fill((await readFile(path.join(fixtureDir, `${role}-password`), 'utf8')).trim());
    await page.locator('#kc-login').click();
    const link = page.getByRole('link', { name: 'Integration Studio', exact: true });
    await link.waitFor();
    if (!(await page.getByRole('heading', { name: 'Integration Studio', exact: true }).isVisible())) await link.click();
    await page.getByRole('heading', { name: 'Reference profile draft', exact: true }).waitFor();
    const observed = authorityResponse ?? await responseFor(page, studio + '/authority', 'GET');
    const granted = await successful(observed, 200);
    assert.equal(granted.actorId, account.actorId);
    assert.deepEqual([...granted.scopes].sort(), [...account.scopes].sort());
    assert.equal(await page.evaluate(() => [localStorage, sessionStorage].some(storage =>
      Object.values(storage).some(value => /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\./.test(value)))), false);

    await run(page, observed.request());
  } catch (error) {
    const current = page && new URL(page.url());
    console.error(JSON.stringify({ role, origin: current?.origin, pathname: current?.pathname,
      callbackCodePresent: current?.searchParams.has('code'), callbackErrorPresent: current?.searchParams.has('error'),
      events: diagnostics.slice(-24) }));
    throw error;
  } finally {
    if (context) await context.close();
    await rm(home, { recursive: true, force: true });
  }
}

let version;
let mismatch;
const mismatchProfile = fixture.profileId + '-mismatch';
let review;
let publication;

async function selectVersion(page, target = version, profileId = fixture.profileId) {
  const detail = responseFor(page, versions + '/' + target.versionId, 'GET');
  await page.getByRole('button').filter({ has: page.getByText(profileId, { exact: true }) }).click();
  const evidence = await successful(detail, 200);
  assert.equal(evidence.versionId, target.versionId);
  assert.deepEqual(evidence.proof, target.proof);
  await page.getByText(target.versionId, { exact: true }).waitFor();
  return evidence;
}

async function expectFixtureEvidence(page, expectedLeft, matchStatus) {
  const evidence = page.getByRole('region', { name: 'Saved fixture evidence', exact: true });
  const savedFixture = evidence.getByRole('region', { name: `Fixture ${fixture.fixtures[0].fixtureId}`, exact: true });
  await savedFixture.getByText(matchStatus, { exact: true }).waitFor();
  for (const [label, left] of [['Expected output', expectedLeft], ['Observed output', '16.000']]) {
    const side = savedFixture.getByRole('group', { name: label, exact: true });
    await side.getByText('Reference parsed', { exact: true }).waitFor();
    await side.getByText('15.0', { exact: true }).waitFor();
    await side.getByText(left, { exact: true }).waitFor();
  }
}

await withActor('author', async page => {
  await page.getByRole('textbox', { name: /^Approved profile lock SHA-256(?:\s*\*)?$/ }).fill(fixture.referenceProfileLockSha256);
  await page.getByRole('textbox', { name: /^Draft profile ID(?:\s*\*)?$/ }).fill(fixture.profileId);
  await page.getByRole('textbox', { name: /^Synthetic fixture JSON(?:\s*\*)?$/ }).fill(JSON.stringify(fixture.fixtures));
  const preview = responseFor(page, studio + '/reference-preview', 'POST');
  await page.getByRole('button', { name: 'Run fixture preview', exact: true }).click();
  const evaluated = await successful(preview, 200);
  assert.equal(evaluated.reasonCode, 'FIXTURES_MATCH');
  assert.equal(evaluated.fixtures[0].matchesExpected, true);
  assert.equal(evaluated.fixtures[0].evidenceSha256, fixture.fixtures[0].evidenceSha256);
  assert.deepEqual(evaluated.fixtures[0].observations.map(item => [item.valueOriginal, item.decimalScale]), [['15.0', 1], ['16.000', 3]]);
  const created = responseFor(page, versions, 'POST');
  await page.getByRole('button', { name: 'Save draft for review', exact: true }).click();
  version = await successful(created, 201);
  assert.match(version.versionId, /^[0-9a-f-]{36}$/);
  assert.equal(version.state, 'DRAFT');
  assert.equal(version.proof.draftSha256, evaluated.draftSha256);
  const evidence = await selectVersion(page);
  assert.equal(evidence.authoredBy, fixture.accounts.author.actorId);
  assert.equal(await page.getByRole('button', { name: 'Approve fixtures', exact: true }).count(), 0);
  assert.equal(await page.getByRole('button', { name: 'Download signed publication', exact: true }).count(), 0);

  const mismatchingFixtures = structuredClone(fixture.fixtures);
  Object.assign(mismatchingFixtures[0].expectedObservations[1], { valueOriginal: '16.00', valueDecimal: '16.00', decimalScale: 2 });
  await page.getByRole('textbox', { name: /^Draft profile ID(?:\s*\*)?$/ }).fill(mismatchProfile);
  await page.getByRole('textbox', { name: /^Synthetic fixture JSON(?:\s*\*)?$/ }).fill(JSON.stringify(mismatchingFixtures));
  const mismatchPreview = responseFor(page, studio + '/reference-preview', 'POST');
  await page.getByRole('button', { name: 'Run fixture preview', exact: true }).click();
  assert.equal((await successful(mismatchPreview, 200)).reasonCode, 'FIXTURES_DIFFER');
  const savedMismatch = responseFor(page, versions, 'POST');
  await page.getByRole('button', { name: 'Save draft for review', exact: true }).click();
  mismatch = await successful(savedMismatch, 201);
  assert.equal(mismatch.state, 'DRAFT');
});
await withActor('reviewer', async page => {
  await selectVersion(page, mismatch, mismatchProfile);
  await expectFixtureEvidence(page, '16.00', 'Fixture output differs');
  await page.getByLabel('Review reason code', { exact: true }).fill('SYNTHETIC_FIXTURE_DIFFERS');
  assert.equal(await page.getByRole('button', { name: 'Approve fixtures', exact: true }).isEnabled(), false);
  const rejected = responseFor(page, versions + '/' + mismatch.versionId + '/review', 'POST');
  await page.getByRole('button', { name: 'Reject', exact: true }).click();
  assert.equal((await successful(rejected, 201)).state, 'REJECTED');

  await selectVersion(page);
  await expectFixtureEvidence(page, '16.000', 'Fixture verified');
  await page.getByLabel('Review reason code', { exact: true }).fill('SYNTHETIC_FIXTURE_VERIFIED');
  const reviewed = responseFor(page, versions + '/' + version.versionId + '/review', 'POST');
  await page.getByRole('button', { name: 'Approve fixtures', exact: true }).click();
  review = await successful(reviewed, 201);
  assert.equal(review.state, 'APPROVED');
  assert.deepEqual(review.proof, version.proof);
  assert.equal(await page.getByRole('button', { name: 'Sign and publish', exact: true }).count(), 0);
});
await withActor('publisher', async page => {
  const evidence = await selectVersion(page);
  assert.equal(evidence.review.actor, fixture.accounts.reviewer.actorId);
  assert.equal(evidence.review.id, review.reviewId);
  const published = responseFor(page, versions + '/' + version.versionId + '/publish', 'POST');
  await page.getByRole('button', { name: 'Sign and publish', exact: true }).click();
  publication = await successful(published, 201);
  assert.equal(publication.state, 'PUBLISHED');
  assert.equal(publication.publishedBy, fixture.accounts.publisher.actorId);
  assert.equal(publication.certificateSha256, fixture.signerSha256);
  const downloaded = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed publication', exact: true }).click();
  const file = await downloaded;
  assert.equal(file.suggestedFilename(), `device-connect-studio-publication-${publication.publicationId}.json`);
  assert.deepEqual(JSON.parse(await readFile(await file.path(), 'utf8')), publication);
  assert.equal(digest(await readFile(path.join(fixtureDir, 'publication.cer'))), fixture.signerSha256);
  const directory = await mkdtemp(path.join(tmpdir(), 'dc-studio-proof-'));
  try {
    async function verify(contentField, signatureField, expectedHash) {
      const bytes = Buffer.from(publication[contentField], 'base64');
      assert.equal(digest(bytes), expectedHash);
      const content = path.join(directory, 'body');
      const signature = path.join(directory, 'signature');
      await writeFile(content, bytes, { mode: 0o600 });
      await writeFile(signature, Buffer.from(publication[signatureField], 'base64'), { mode: 0o600 });
      execFileSync('openssl', ['cms', '-verify', '-binary', '-inform', 'DER', '-in', signature,
        '-content', content, '-nointern', '-certfile', path.join(fixtureDir, 'signer/publication.pem'), '-noverify',
        '-out', path.join(directory, 'verified')], { stdio: 'ignore' });
      return bytes;
    }
    const lock = JSON.parse(await verify('exactDraftLockBase64', 'lockSignatureBase64', version.proof.draftSha256));
    const manifest = JSON.parse(await verify('exactManifestBase64', 'manifestSignatureBase64', publication.manifestSha256));
    assert.equal(lock.certification, 'SIMULATOR_ONLY');
    assert.equal(manifest.tenantId, fixture.tenantId);
    assert.equal(manifest.facilityId, fixture.facilityId);
    assert.equal(manifest.versionId, version.versionId);
    assert.equal(manifest.reviewId, review.reviewId);
    assert.deepEqual(manifest.proof, version.proof);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
  assert.equal(await page.getByRole('button', { name: 'Authorize deployment handoff', exact: true }).count(), 0);
});
await withActor('deployer', async page => {
  const evidence = await selectVersion(page);
  assert.equal(evidence.publication.manifestSha256, publication.manifestSha256);
  const authorized = responseFor(page, versions + '/' + version.versionId + '/deployment-authorizations', 'POST');
  await page.getByRole('button', { name: 'Authorize deployment handoff', exact: true }).click();
  const handoff = await successful(authorized, 201);
  assert.equal(handoff.state, 'DEPLOYMENT_HANDOFF_RECORDED');
  assert.equal(handoff.publicationId, publication.publicationId);
  assert.equal(handoff.manifestSha256, publication.manifestSha256);
  assert.ok(Date.parse(handoff.expiresAtUtc) > Date.parse(publication.publishedAtUtc));
  const details = page.locator('dl[aria-label="Recorded deployment handoff"]');
  await details.getByText('Handoff ID', { exact: true }).waitFor();
  await details.getByText(handoff.handoffId, { exact: true }).waitFor();
  await details.getByText('Handoff expires at (UTC)', { exact: true }).waitFor();
  await details.getByText(handoff.expiresAtUtc, { exact: true }).waitFor();
  assert.equal(await details.locator('time').getAttribute('datetime'), handoff.expiresAtUtc);
});
await withActor('outside', async (page, request) => {
  await page.getByText('No profile versions saved.', { exact: true }).waitFor();
  const authorization = await request.headerValue('authorization');
  assert.ok(authorization?.startsWith('Bearer '));
  // Use the real Chromium context and its pinned synthetic CA for this direct API check.
  const crossScope = await page.evaluate(async ({ resource, authorization }) => {
    const response = await fetch(resource, { headers: { authorization }, redirect: 'error' });
    return { status: response.status, code: (await response.json()).code };
  }, { resource: versions + '/' + version.versionId, authorization });
  assert.deepEqual(crossScope, { status: 404, code: 'STUDIO_VERSION_UNAVAILABLE' });
});

console.log('PASS Keycloak PKCE Studio preview, scoped draft, independent review and publication, signed lock, and synthetic deployment handoff.');
