#!/usr/bin/env node
// Opens the Vaka web admin in a headless browser as the configured operator. For finding out
// how the web app does something, so the client can do the same; day-to-day work needs no
// browser.
//
//   vaka-browser.mjs page <route> [--shot f.png]   open #/<route>, print the visible text
//   vaka-browser.mjs net <route>                   open #/<route>, list the API calls it makes
//
// Setup, once, in this directory:
//   npm install && npx playwright-core install chromium-headless-shell
// Settings and login are the same files and VAKA_* variables the Python client reads.
// VAKA_CHROMIUM points at a browser binary if Playwright's own is not wanted. VAKA_CA_FILE is
// not used here: the browser trusts what the system trusts.
import { chromium } from 'playwright-core';
import fs from 'fs';
import os from 'os';
import path from 'path';

function readEnvFile(file) {
  const env = {};
  if (!fs.existsSync(file)) return env;
  for (let line of fs.readFileSync(file, 'utf8').split('\n')) {
    line = line.trim();
    const i = line.indexOf('=');
    if (!line || line.startsWith('#') || i < 0) continue;
    let value = line.slice(i + 1).trim();
    if (value.length >= 2 && value[0] === value[value.length - 1] && '\'"'.includes(value[0])) value = value.slice(1, -1);
    env[line.slice(0, i).replace(/^export /, '').trim()] = value;
  }
  return env;
}

function loadConfig() {
  const profile = process.env.VAKA_PROFILE || '';
  if (profile && !/^[A-Za-z0-9._-]+$/.test(profile)) throw new Error('VAKA_PROFILE is not a plain name');
  const dir = path.join(os.homedir(), '.config', 'axema-vaka', profile);
  const secretsFile = process.env.VAKA_SECRETS || path.join(dir, 'secrets.env');
  if (fs.existsSync(secretsFile) && (fs.statSync(secretsFile).mode & 0o077)) {
    throw new Error(`${secretsFile} holds the operator password and is readable by others: chmod 600 it`);
  }
  const env = { ...readEnvFile(secretsFile), ...readEnvFile(process.env.VAKA_SETTINGS || path.join(dir, 'settings.env')) };
  for (const [k, v] of Object.entries(process.env)) if (k.startsWith('VAKA_') && v) env[k] = v;
  for (const k of ['VAKA_URL', 'VAKA_USER', 'VAKA_PASS']) if (!env[k]) throw new Error(`${k} not set`);
  return env;
}

function usage(msg) {
  if (msg) console.error('error: ' + msg);
  console.error('usage: vaka-browser.mjs page <route> [--shot file] | net <route>');
  process.exit(2);
}

const args = process.argv.slice(2);
const shotAt = args.indexOf('--shot');
const shot = shotAt < 0 ? null : args.splice(shotAt, 2)[1];
const [cmd, target] = args;
if (!['page', 'net'].includes(cmd) || !target) usage();

let env;
try { env = loadConfig(); } catch (e) { usage(e.message); }
const base = env.VAKA_URL.replace(/\/+$/, '');
const api = base + '/web_client/';
const host = new URL(base).hostname;
if (new URL(base).protocol === 'http:' && env.VAKA_ALLOW_HTTP !== '1'
    && !['127.0.0.1', 'localhost', '::1'].includes(env.VAKA_CONNECT_IP || host)) {
  usage('VAKA_URL is plain http: refused, the login would travel in the clear. Use https, or set VAKA_ALLOW_HTTP=1');
}

const launchArgs = [];
// reach the controller on its tunnel address while the certificate is still checked against its name
if (env.VAKA_CONNECT_IP) launchArgs.push(`--host-resolver-rules=MAP ${host} ${env.VAKA_CONNECT_IP}`);
if (process.getuid && process.getuid() === 0) launchArgs.push('--no-sandbox');
const browser = await chromium.launch({ args: launchArgs, ...(env.VAKA_CHROMIUM ? { executablePath: env.VAKA_CHROMIUM } : {}) });
let code = 0;
try {
  const ctx = await browser.newContext({ locale: env.VAKA_LANG === 'sv' ? 'sv-SE' : 'en-GB', viewport: { width: 1500, height: 1000 } });
  const page = await ctx.newPage();
  const calls = [];
  page.on('response', (r) => {
    const u = r.url();
    if (u.startsWith(api) && !u.includes('session/login')) calls.push(`${r.request().method()} ${r.status()} ${u.slice(api.length)}`);
  });

  // log in through the app's own form
  const loginDone = page.waitForResponse((r) => r.url().includes('session/login'), { timeout: 30000 });
  await page.goto(base + '/', { waitUntil: 'networkidle' });
  await page.locator('input[formcontrolname="userName"]').fill(env.VAKA_USER);
  await page.locator('input[formcontrolname="password"]').fill(env.VAKA_PASS);
  await page.keyboard.press('Enter');
  const lr = await loginDone;
  const session = await lr.json().catch(() => ({}));
  if (lr.status() !== 200 || !session.id) throw new Error(`login failed: HTTP ${lr.status()}`);
  if (session.force_pwd_change) throw new Error('Vaka demands a password change (force_pwd_change=1): do that by hand first');
  await page.waitForURL(/#\/(users|second_auth)/, { timeout: 20000 });
  if (page.url().includes('second_auth')) throw new Error('Vaka asked for a second authentication step');
  await page.waitForLoadState('networkidle');
  console.error(`# logged in as ${session.user_name} (id ${session.id}), Vaka ${session.version}`);

  calls.length = 0;
  await page.goto(`${base}/#/${target.replace(/^[#/]+/, '')}`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(1500);
  console.log(cmd === 'page' ? await page.innerText('body') : calls.join('\n'));
  if (shot) { await page.screenshot({ path: shot, fullPage: true }); console.error('# screenshot ' + shot); }

  // leave no session behind: one operator, one session
  const tok = ((await ctx.cookies()).find((c) => c.name === 'XSRF-TOKEN') || {}).value || '';
  const lo = await page.evaluate(async ({ url, tok }) => {
    try { const r = await fetch(url, { credentials: 'include', headers: { 'X-XSRF-TOKEN': tok } }); return r.status; } catch (e) { return String(e); }
  }, { url: api + 'session/logout', tok });
  console.error(`# logout -> ${lo}`);
} catch (e) {
  console.error('error: ' + e.message);
  code = 1;
} finally {
  await browser.close();
}
process.exit(code);
