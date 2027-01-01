import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const site = 'https://localhost:8543';
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
const url = new URL(input.verificationUri);
if (process.platform !== 'linux' || url.origin !== site || !url.pathname.startsWith('/realms/device-connect/') ||
    !/^[-A-Z0-9]{4,16}$/.test(input.userCode) || !/^operator-[ab]$/.test(input.username)) {
  throw Error('The automated Device Grant requires the Linux synthetic HTTPS test realm.');
}
const home = await mkdtemp(path.join(tmpdir(), 'dc-browser-'));
try {
  const db = path.join(home, '.pki/nssdb');
  await mkdir(db, { recursive: true });
  execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${db}`], { stdio: 'ignore' });
  execFileSync('certutil', ['-A', '-n', 'Device Connect synthetic TLS CA', '-t', 'C,,', '-d', `sql:${db}`,
    '-i', path.join(root, '.dev/pki/tls-ca.pem')], { stdio: 'ignore' });
  const context = await chromium.launchPersistentContext(path.join(home, 'profile'), {
    headless: true,
    env: { ...process.env, HOME: home },
    args: ['--disable-background-networking', '--disable-component-update']
  });

  try {
    await context.route('**/*', async (route) => {
      if (new URL(route.request().url()).origin === site) await route.continue();
      else await route.abort();
    });
    const password = (await readFile(path.join(root, `.dev/auth/${input.username}-password`), 'utf8')).trim();
    const page = context.pages()[0];
    await page.goto(url.href, { waitUntil: 'domcontentloaded' });
    for (let step = 0; step < 20; step++) {
      const user = page.locator('input#username');
      const code = page.locator('input[name="user_code"]');
      const confirm = page.locator('#kc-accept, button[name="accept"], input[name="accept"]').first();
      const form = page.locator('form').filter({ has: page.locator('input[name="user_code"]') });
      if (await user.isVisible()) {
        await user.fill(input.username);
        await page.locator('input#password').fill(password);
        await page.locator('#kc-login').click();
      } else if (await code.isVisible()) {
        await code.fill(input.userCode);
        await form.locator('input[type="submit"], button[type="submit"]').first().click();
      } else if (await confirm.isVisible()) {
        await confirm.click();
      } else if (await page.getByText(/device login successful|successfully logged in|device.*authorized|close this (window|tab)/i).first().isVisible()) {
        break;
      } else {
        await new Promise((resolve) => setTimeout(resolve, 500));
      }
      if (new URL(page.url()).origin !== site) throw Error('Unexpected synthetic authorization origin.');
    }
  } finally {
    await context.close();
  }
} finally {
  await rm(home, { recursive: true, force: true });
}
