/** Isolated admin-console UI fixtures over webui/out. Mocked API only: never backend, permission or industrial acceptance.
 * node scripts/validation/admin_console_controls.cjs [SCREENSHOT_DIR]
 * Server-side authorization is covered by internal/catalog/admin_test.go and internal/jobs/integration/admin_console_test.go. */
const fs = require('fs'), path = require('path'), http = require('http'), assert = require('assert/strict');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const root = path.resolve('webui/out');
const shots = process.argv[2] ? path.resolve(process.argv[2]) : '';
if (shots) fs.mkdirSync(shots, { recursive: true });
const types = { '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2', '.woff': 'font/woff' };
const server = http.createServer((req, res) => {
  let p = path.join(root, new URL(req.url, 'http://local').pathname);
  if (!p.startsWith(root + path.sep) && p !== root) { res.writeHead(403).end(); return; }
  if (fs.existsSync(p) && fs.statSync(p).isDirectory()) p = path.join(p, 'index.html');
  if (!fs.existsSync(p)) { res.writeHead(404).end(); return; }
  res.setHeader('Content-Type', types[path.extname(p)] || 'text/html');
  fs.createReadStream(p).pipe(res);
});

const now = Date.now(), iso = ms => new Date(now - ms).toISOString();
function fixture() {
  const users = [
    { id: 'u-admin', username: 'tanaka', role: 'admin', disabled_at: null, created_at: iso(9e9), active_sessions: 2, last_login_at: iso(6e4), dataset_grants: 0 },
    { id: 'u-ops', username: 'ops-admin', role: 'admin', disabled_at: null, created_at: iso(8e9), active_sessions: 0, last_login_at: iso(4e8), dataset_grants: 0 },
    { id: 'u-ana', username: 'analyst-li', role: 'analyst', disabled_at: null, created_at: iso(5e9), active_sessions: 1, last_login_at: iso(36e5), dataset_grants: 2 },
    { id: 'u-vic', username: 'viewer-chen', role: 'viewer', disabled_at: null, created_at: iso(3e9), active_sessions: 0, last_login_at: iso(2e8), dataset_grants: 1 },
    { id: 'u-old', username: 'intern-2025', role: 'analyst', disabled_at: iso(6e9), created_at: iso(9e9), active_sessions: 0, last_login_at: iso(7e9), dataset_grants: 1 },
  ];
  const datasets = [
    { id: 'ds-swat', name: 'SWaT 2026-10 collection', batch: 'b-1024', source_kind: 'synthetic', access: 'admin' },
    { id: 'ds-r19', name: 'R19 formal backup-offline', batch: 'r19', source_kind: 'synthetic', access: 'admin' },
  ];
  const acl = {
    'ds-swat': [{ user_id: 'u-ana', access: 'owner' }, { user_id: 'u-vic', access: 'viewer' }, { user_id: 'u-old', access: 'analyst' }],
    'ds-r19': [{ user_id: 'u-ana', access: 'analyst' }],
  };
  const actions = [
    ['login', 'ok', 'u-admin', null, null, null], ['acl_grant', 'ok', 'u-admin', 'ds-swat', null, 'u-vic/viewer'],
    ['run_create', 'ok', 'u-ana', 'ds-swat', 'job-7f3a91c2d4', null], ['login', 'denied', null, null, null, null],
    ['request_rejected', 'http_403', 'u-vic', null, null, null], ['user_disable', 'ok', 'u-admin', null, null, 'u-old'],
    ['user_sessions_revoke', 'ok', 'u-admin', null, null, 'u-old/1'], ['file_upload', 'ok', 'u-ana', 'ds-swat', null, 'f-91ac'],
    ['run_gate_rejected', 'preflight_required', 'u-ana', 'ds-r19', null, null], ['preflight', 'ok', 'u-ana', 'ds-swat', null, null],
  ];
  const audit = Array.from({ length: 140 }, (_, i) => {
    const [action, outcome, user, ds, job, object] = actions[i % actions.length];
    return { id: 1000 - i, occurred_at: iso(i * 9e5), user_id: user, username: users.find(u => u.id === user)?.username ?? null, dataset_id: ds, dataset_name: datasets.find(d => d.id === ds)?.name ?? null, job_id: job, action, outcome, details: object ? { object } : {} };
  });
  return { users, datasets, acl, audit };
}
const operations = () => ({
  version: 'operations-1', status: 'degraded', observed_at: new Date().toISOString(),
  thresholds: { worker_stale_seconds: 120, queue_warn_seconds: 60, disk_low_bytes: 1073741824 },
  queue: { eligible: 3, delayed: 1, running: 2, oldest_eligible_wait_seconds: 412, expired_leases: 0, retry_queued: 1, retried_jobs: 4, additional_attempts: 5 },
  workers: [
    { worker: 'resident-eu-1', last_seen: iso(8e3), last_kind: 'heartbeat', age_seconds: 8, online: true },
    { worker: 'resident-eu-2', last_seen: iso(3e4), last_kind: 'claim', age_seconds: 30, online: true },
    { worker: 'resident-eu-legacy', last_seen: iso(864e5), last_kind: 'heartbeat', age_seconds: 86400, online: false },
  ],
  worker_total: 3, worker_fresh: 2, worker_has_more: false,
  storage: [
    { name: 'shared_inputs', accessible: true, free_bytes: 182e9, total_bytes: 250e9 },
    { name: 'catalog_inputs', accessible: true, free_bytes: 182e9, total_bytes: 250e9 },
    { name: 'shared_jobs', accessible: true, free_bytes: 182e9, total_bytes: 250e9 },
    { name: 'control', accessible: true, free_bytes: 0.6e9, total_bytes: 20e9, reason: 'storage_space_low' },
  ],
  retained_error_counts: { parse: 2, resource: 1, execution: 3 },
  errors: [
    { run_id: 'job-7f3a91c2d4', state: 'failed', attempt: 2, category: 'parse', dataset_id: 'ds-swat' },
    { run_id: 'job-1c09be77aa', state: 'failed', attempt: 1, category: 'resource', dataset_id: 'ds-r19' },
    { run_id: 'job-55d2e0f013', state: 'queued', attempt: 1, category: 'execution', dataset_id: 'ds-swat' },
  ],
  error_page: { offset: 0, limit: 20, returned: 3, total: 6, has_more: false },
  alerts: [{ code: 'queue_wait_exceeded', severity: 'warning', count: 3 }, { code: 'retry_pending', severity: 'warning', count: 1 }, { code: 'storage_space_low', severity: 'critical', count: 1 }],
});

(async () => {
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + server.address().port;
  const browser = await chromium.launch({ headless: true, channel: process.env.UI_CHROME ? 'chrome' : undefined });
  const errors = [], calls = [], patches = [];
  try {
    for (const theme of ['dark', 'light']) {
      const state = fixture();
      const context = await browser.newContext({ viewport: { width: 1440, height: 960 }, deviceScaleFactor: shots ? 2 : 1, reducedMotion: 'reduce' });
      await context.addInitScript(t => localStorage.setItem('wb-theme', t), theme);
      const page = await context.newPage();
      page.on('pageerror', e => errors.push(e.message));
      await page.route('**/api/v3/**', async route => {
        const req = route.request(), url = new URL(req.url()), p = url.pathname.replace('/api/v3', ''), m = req.method();
        const send = (v, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(v) });
        calls.push(m + ' ' + p + url.search);
        const fail = (status, code) => send({ error: { code, message: code } }, status);
        if (p === '/session') return send({ user: { id: 'u-admin', username: 'tanaka', role: 'admin' } });
        if (p === '/datasets') return send({ datasets: state.datasets });
        if (p === '/health/workers') return send({ worker_total: 3, worker_fresh: 2, newest_seen_age_seconds: 8, stale_seconds: 120 });
        if (p === '/health/operations') return send(operations());
        if (p === '/users' && m === 'GET') return send({ users: state.users });
        if (p === '/users' && m === 'POST') {
          const body = req.postDataJSON();
          const user = { id: 'u-' + body.username, username: body.username, role: body.role, disabled_at: null, created_at: new Date().toISOString(), active_sessions: 0, last_login_at: null, dataset_grants: 0 };
          state.users.push(user);
          return send({ user: { id: user.id, username: user.username, role: user.role } }, 201);
        }
        let match = p.match(/^\/users\/([^/]+)$/);
        if (match && m === 'PATCH') {
          const user = state.users.find(u => u.id === match[1]), body = req.postDataJSON();
          patches.push({ id: match[1], body });
          if (body.disabled === true && user.id === 'u-admin') return fail(409, 'self_disable');
          let revoked = 0;
          if (body.role) user.role = body.role;
          if (body.disabled === true) { user.disabled_at = new Date().toISOString(); revoked = user.active_sessions; user.active_sessions = 0; }
          if (body.disabled === false) user.disabled_at = null;
          if (body.password || body.revoke_sessions) { revoked = user.active_sessions; user.active_sessions = 0; }
          return send({ user, revoked_sessions: revoked });
        }
        match = p.match(/^\/users\/([^/]+)\/acl$/);
        if (match) return send({ user_id: match[1], grants: Object.entries(state.acl).flatMap(([ds, rows]) => rows.filter(r => r.user_id === match[1]).map(r => ({ dataset_id: ds, dataset_name: state.datasets.find(d => d.id === ds).name, access: r.access }))) });
        match = p.match(/^\/datasets\/([^/]+)\/acl(?:\/([^/]+))?$/);
        if (match) {
          const rows = state.acl[match[1]] ??= [];
          if (m === 'POST') { const body = req.postDataJSON(); const row = rows.find(r => r.user_id === body.user_id); if (row) row.access = body.access; else rows.push({ user_id: body.user_id, access: body.access }); return send({ dataset_id: match[1], user_id: body.user_id, access: body.access }); }
          if (m === 'DELETE') { const i = rows.findIndex(r => r.user_id === match[2]); if (rows[i].access === 'owner') return fail(409, 'owner_grant'); rows.splice(i, 1); return send({ revoked: 'viewer' }); }
          return send({ dataset_id: match[1], grants: rows.map(r => { const u = state.users.find(x => x.id === r.user_id); return { user_id: u.id, username: u.username, role: u.role, disabled_at: u.disabled_at, access: r.access }; }) });
        }
        if (p === '/audit') {
          const q = url.searchParams, limit = Number(q.get('limit') || 200), before = Number(q.get('before') || 0);
          const rows = state.audit.filter(e => (!before || e.id < before) && (!q.get('action') || e.action === q.get('action')) && (!q.get('user_id') || e.user_id === q.get('user_id')) && (!q.get('dataset_id') || e.dataset_id === q.get('dataset_id')) && (!q.get('problems') || !['ok', 'accepted', 'queued'].includes(e.outcome)));
          const page = rows.slice(0, limit);
          return send({ events: page, has_more: rows.length > limit, next_before: rows.length > limit ? page.at(-1).id : null });
        }
        if (p.startsWith('/datasets/ds-')) return send({ dataset: state.datasets[0], files: [], configs: [] });
        if (p === '/runs') return send({ runs: [] });
        return send({});
      });
      const shot = async name => { if (shots) await page.screenshot({ path: path.join(shots, `${name}-${theme}.png`) }); };
      const nav = page.getByRole('navigation', { name: '工作区导航' });

      await page.goto(base + '/workbench/');
      await nav.getByRole('link', { name: '系统管理', exact: true }).click();
      const admin = page.getByRole('region', { name: '系统管理', exact: true });
      await admin.waitFor();
      assert.equal(await page.getByRole('tab', { name: /运行状况/ }).getAttribute('aria-selected'), 'true');
      await page.getByRole('region', { name: '告警' }).getByText('存储空间不足').waitFor();
      assert.equal(await page.locator('.wb-admin-tile').count(), 5);
      assert.match(await page.locator('.wb-admin-tile').nth(4).innerText(), /2 \/ 3/);
      await page.getByRole('region', { name: 'Worker 观测' }).getByText('失联').waitFor();
      await shot('admin-health');

      // Keyboard tab switching follows the WAI-ARIA tabs pattern and keeps ?tab= in the URL.
      await page.getByRole('tab', { name: /运行状况/ }).focus();
      await page.keyboard.press('ArrowRight');
      assert.equal(await page.getByRole('tab', { name: /用户/ }).getAttribute('aria-selected'), 'true');
      assert.equal(new URL(page.url()).searchParams.get('tab'), 'users');
      const list = page.getByRole('region', { name: '用户列表' });
      await list.getByText('intern-2025').waitFor();
      assert.equal(await list.locator('tbody tr').count(), 5);

      await page.getByLabel('新用户名', { exact: true }).fill('auditor-wu');
      await page.getByLabel('初始密码', { exact: true }).fill('short');
      await page.getByRole('button', { name: '创建用户', exact: true }).click();
      await page.getByRole('alert').filter({ hasText: '12–72' }).waitFor();
      await page.getByLabel('初始密码', { exact: true }).fill('a-long-enough-password');
      await page.getByLabel('新用户角色', { exact: true }).selectOption('viewer');
      await page.getByRole('button', { name: '创建用户', exact: true }).click();
      await page.getByRole('status').filter({ hasText: '已创建 auditor-wu' }).waitFor();
      assert.equal(await list.locator('tbody tr').count(), 6);

      await page.getByRole('button', { name: '管理用户 analyst-li', exact: true }).click();
      const detail = page.getByRole('region', { name: '用户详情' });
      await detail.getByText('SWaT 2026-10 collection').waitFor();
      await shot('admin-users');
      await detail.getByRole('button', { name: '停用账号', exact: true }).click();
      await detail.getByRole('group', { name: '确认停用' }).waitFor();
      await shot('admin-users-confirm');
      await detail.getByRole('button', { name: '确认停用', exact: true }).click();
      await detail.getByRole('status').filter({ hasText: '已停用，注销 1 个会话' }).waitFor();
      assert.deepEqual(patches.at(-1), { id: 'u-ana', body: { disabled: true } });
      assert(calls.some(c => c === 'PATCH /users/u-ana'));
      await detail.getByRole('button', { name: '启用账号', exact: true }).click();
      await detail.getByRole('status').filter({ hasText: '已重新启用' }).waitFor();
      await detail.getByLabel('新密码').fill('another-long-password');
      await detail.getByRole('button', { name: '重置密码', exact: true }).click();
      await detail.getByRole('status').filter({ hasText: '密码已重置' }).waitFor();
      assert.deepEqual(patches.at(-1), { id: 'u-ana', body: { password: 'another-long-password' } });

      // Self guards are visible before the server refuses.
      await page.getByRole('button', { name: '管理用户 tanaka', exact: true }).click();
      assert(await detail.getByRole('button', { name: '停用账号', exact: true }).isDisabled());
      await detail.getByText('不能停用当前登录的账号。').waitFor();

      // A grant link in the user detail opens the access tab on that dataset.
      await page.getByRole('button', { name: '管理用户 viewer-chen', exact: true }).click();
      await detail.getByRole('button', { name: 'SWaT 2026-10 collection' }).click();
      assert.equal(await page.getByRole('tab', { name: /授权/ }).getAttribute('aria-selected'), 'true');
      assert.equal(await page.getByLabel('授权数据集').inputValue(), 'ds-swat');
      const grants = page.getByRole('region', { name: '当前授权' });
      await grants.getByText('viewer-chen').waitFor();
      await grants.getByText('创建者，不可移除').waitFor();
      await page.getByLabel('授权用户', { exact: true }).selectOption({ label: 'auditor-wu' });
      await page.getByLabel('授权级别', { exact: true }).selectOption('analyst');
      await page.getByRole('button', { name: '保存授权', exact: true }).click();
      await page.getByRole('status').filter({ hasText: '已授予 auditor-wu' }).waitFor();
      await grants.getByText('实际只读').waitFor();
      await shot('admin-access');
      await grants.getByRole('button', { name: '移除 viewer-chen 的访问', exact: true }).click();
      await grants.getByRole('button', { name: '确认移除', exact: true }).click();
      await page.getByRole('status').filter({ hasText: '已移除 viewer-chen' }).waitFor();
      assert(calls.includes('DELETE /datasets/ds-swat/acl/u-vic'));

      await page.getByRole('tab', { name: /审计/ }).click();
      const table = page.locator('.wb-admin-audit-table tbody tr');
      await table.first().waitFor();
      assert.equal(await table.count(), 100);
      await shot('admin-audit');
      await page.getByRole('button', { name: /加载更早的/ }).click();
      await page.waitForFunction(() => document.querySelectorAll('.wb-admin-audit-table tbody tr').length === 140);
      assert(calls.some(c => c.startsWith('GET /audit?limit=100&before=901')));
      await page.getByLabel('仅拒绝与失败').check();
      await page.waitForFunction(() => [...document.querySelectorAll('.wb-admin-audit-table tbody tr')].every(r => r.dataset.tone === 'danger'));
      await page.getByLabel('按操作筛选').selectOption('user_disable');
      await page.getByText('没有符合筛选的记录。').waitFor();
      await page.getByRole('button', { name: '清除筛选', exact: true }).click();
      await page.waitForFunction(() => document.querySelectorAll('.wb-admin-audit-table tbody tr').length === 100);

      // Phone width: tabs scroll, panels stack.
      await page.setViewportSize({ width: 390, height: 844 });
      await page.getByRole('tab', { name: /运行状况/ }).click();
      await page.getByRole('region', { name: '告警' }).waitFor();
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), 'admin console overflows at phone width');
      await shot('admin-phone-health');
      await context.close();
    }
    assert.deepEqual(errors, []);
    console.log('admin console controls passed' + (shots ? ' · screenshots in ' + shots : ''));
  } finally { await browser.close(); server.close(); }
})().catch(e => { console.error(e); server.close(); process.exitCode = 1; });
