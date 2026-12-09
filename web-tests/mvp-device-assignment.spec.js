import {expect, test} from '@playwright/test';

const origin = 'http://127.0.0.1:17851';
const clone = value => structuredClone(value);
const state = async request => (await request.post(origin + '/fixture/state', {data: {}})).json();

function snapshots(now) {
 const layer = (id, kind, revision = 1) => ({id, kind, priority: 0, revision, changes: [], permissions: []});
 const target = {
  device: 'device-a', owner: 'synthetic-user', state: 'assigned', revision: 7, hash: 'a'.repeat(64),
  policyRevision: 23, publicationSource: 'matches_desired', mode: 'wifi', approvalUntilMs: now + 600000,
  layers: [layer('template-a', 'template', 2), layer('target-group', 'group', 4),
   layer('synthetic-user', 'user', 3), layer('device-a', 'device', 5), layer('device-a', 'local', 2)],
  effective: {document: {}, fields: {}, restrictions: []},
  activation: {state: 'awaiting_report', activePolicyRevision: 0},
 };
 const source = {...clone(target), device: 'device-b', owner: 'synthetic-source-owner', revision: 11,
  hash: 'b'.repeat(64), mode: 'cellular', approvalUntilMs: now + 300000,
  layers: [layer('template-b', 'template', 3), layer('source-group', 'group'),
   layer('synthetic-source-owner', 'user'), layer('device-b', 'device')],
 };
 source.layers[0].changes = [{path: '/network/dnsStrategy', operation: 'set', value: 'ipv4_only'}];
 return {target, source};
}

async function install(page, request, {manyDevices = false, visibleSource = true} = {}) {
 await page.goto('about:blank');
 await page.unroute('**/control/action');
 await request.post(origin + '/fixture/reset', {data: {}});
 const now = Date.now(), {target, source} = snapshots(now);
 const context = {target, source, requests: [], sourceReads: 0, sourceCompleted: 0,
  currentTarget: clone(target), sourceReply: async () => clone(source)};
 const ids = [target.device, ...(visibleSource ? [source.device] : []),
  ...(manyDevices ? Array.from({length: 96}, (_, i) => 'source-' + String(i).padStart(2, '0')) : [])].sort();
 await page.route('**/control/action', async route => {
  const body = route.request().postDataJSON();
  context.requests.push(body);
  if (body.action === 'configuration.devices.list') {
   const eligible = ids.filter(id => id > (body.payload.after || ''));
   const selected = eligible.slice(0, 32);
   const devices = selected.map(device => ({device, desiredRevision: 7, policyRevision: 23,
    report: {state: 'historical', policyRevision: 22, outcome: 'rolled_back', activePolicyRevision: 21, receivedAtMs: now - 1000}}));
   return route.fulfill({json: {devices, next: eligible.length > 32 ? selected.at(-1) : '',
    observedAtMs: now, ...(body.payload.includeReportExpiry ? {reportExpiry: true} : {})}});
  }
  if (body.action === 'configuration.inventory.get' && body.payload.id === target.device) {
   return route.fulfill({json: clone(context.currentTarget)});
  }
  if (body.action === 'configuration.inventory.get' && body.payload.id === source.device) {
   context.sourceReads++;
   try {
    const reply = await context.sourceReply();
    try { await route.fulfill(reply.status ? {status: reply.status, body: '{}'} : {json: reply}); }
    catch (error) {
     // The delayed-response test verifies cancellation using the real browser signal.
     if (!context.delayedResponse) throw error;
    }
   } finally { context.sourceCompleted++; }
   return;
  }
  return route.continue();
 });
 await page.setViewportSize({width: 390, height: 844});
 await page.goto(origin + '/#inventory-title');
 await expect(page.locator('#load-inventory')).toBeEnabled();
 await expect(page.locator('#device-rows tr')).toHaveCount(Math.min(ids.length, 32));
 return context;
}

async function navigate(page, name) {
 const link = page.getByRole('link', {name, exact: true});
 if (!(await link.isVisible())) await page.locator('#console-nav-toggle').click();
 await link.click();
}

async function openPicker(page) {
 await page.locator('#inventory-device').fill('device-a');
 await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await page.getByRole('link', {name: 'Открыть публикацию', exact: true}).click();
 await expect(page.locator('#assignment-target')).toHaveText('Адресат · устройство device-a · исходная версия 7');
}

async function choose(page) {
 await page.locator('#assignment-source-device').fill('device-b');
 await page.locator('#assignment-source-load').click();
 await expect(page.locator('#assignment-stage')).toBeEnabled();
 await expect(page.locator('#assignment-source-name')).toHaveText('Устройство device-b');
 await expect(page.locator('#assignment-source-template')).toHaveText('template-b · версия 3');
}

async function publish(page) {
 await page.locator('#layer-save').click();
 await expect(page.locator('#layer-version')).toHaveText('Сохранённая версия слоёв: 1');
 await page.locator('#layer-preview').click();
 await expect(page.locator('#layer-poll')).toBeEnabled();
 await page.locator('#layer-poll').click();
 await expect(page.locator('#layer-review')).toBeVisible();
 await expect(page.locator('#layer-publish')).toBeDisabled();
 await page.locator('#layer-confirm').check();
 await page.locator('#layer-publish').click();
 await expect(page.locator('#layer-poll')).toBeEnabled();
 await page.locator('#layer-poll').click();
 await expect(page.locator('#layer-result')).toContainText('Активация Android ещё не подтверждена.');
 await expect(page.locator('#layer-open-target')).toBeEnabled();
}

test('mobile assignment picker replaces only the target template and requires reviewed publication', async ({page, request}) => {
 const context = await install(page, request, {manyDevices: true});
 if (!(await page.locator('#devices-disclosure').evaluate(element => element.open))) {
  await page.locator('#devices-disclosure > summary').click();
 }
 while (await page.locator('#more-devices').isVisible()) await page.locator('#more-devices').click();
 await expect(page.locator('#device-rows tr')).toHaveCount(98);
 await openPicker(page);
 await expect(page.locator('#assignment-source-choice option')).toHaveCount(65);
 await expect(page.locator('#assignment-source-list-note')).toContainText('первые 64');
 await page.locator('#assignment-source-choice').selectOption('device-b');
 await page.locator('#assignment-source-load').click();
 await expect(page.locator('#assignment-stage')).toBeEnabled();
 await expect(page.locator('#assignment-source-review')).toBeFocused();
 expect((await state(request)).operations).toBe(0);
 await page.locator('#assignment-source-review').press('Tab');
 await expect(page.locator('#assignment-stage')).toBeFocused();
 await page.locator('#assignment-stage').press('Enter');
 await expect(page.locator('#layer-save')).toBeFocused();
 const proposal = JSON.parse(await page.locator('#layer-proposal').inputValue());
 expect(proposal).toMatchObject({targetKind: 'device', targetId: context.target.device,
  mode: context.target.mode, approvalUntilMs: context.target.approvalUntilMs});
 expect(proposal.bundles).toEqual([{device: context.target.device, baseRevision: context.target.revision,
  baseHash: context.target.hash, layers: [context.source.layers[0], ...context.target.layers.slice(1)]}]);
 expect(context.requests.filter(row => row.action === 'configuration.inventory.get' && row.payload.id === 'device-b')
  .map(row => row.payload)).toEqual([{id: 'device-b'}]);
 expect((await state(request)).operations).toBe(0);
 await publish(page);
 const result = await state(request);
 expect(result.calls.filter(action => action === 'configuration.publish')).toHaveLength(1);
 expect(result.layerDrafts).toHaveLength(1);
 for (const width of [390, 360]) {
  await page.setViewportSize({width, height: 844});
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
 }
 expect(await page.evaluate(() => localStorage.length + sessionStorage.length)).toBe(0);
});

test('assignment source reply cannot survive changed target session navigation or editor', async ({page, request}) => {
 for (const change of ['target', 'session', 'navigation', 'editor', 'source', 'hidden']) {
  const context = await install(page, request);
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  context.delayedResponse = true;
  context.sourceReply = async () => { await gate; return clone(context.source); };
  await openPicker(page);
  // The Playwright interception may keep response.finished pending after abort.
  // Observe the real request's AbortSignal before releasing the delayed response.
  await page.evaluate(() => {
   const fetch = window.fetch.bind(window);
   window.syntheticAssignmentAborts = 0;
   window.fetch = function(path, options) {
    if (path === '/control/action' && options?.signal && typeof options.body === 'string') {
     const envelope = JSON.parse(options.body);
     if (envelope.action === 'configuration.inventory.get' && envelope.payload.id === 'device-b') {
      options.signal.addEventListener('abort', () => window.syntheticAssignmentAborts++, {once: true});
     }
    }
    return fetch(path, options);
   };
  });
  await page.locator('#assignment-source-device').fill('device-b');
  try {
   await page.locator('#assignment-source-load').click();
   await expect.poll(() => context.sourceReads).toBe(1);
   if (change === 'session') {
    await page.locator('#logout').click();
    await expect(page.locator('#workspace')).toBeHidden();
   } else if (change === 'navigation' || change === 'target') {
    await navigate(page, 'Устройства');
    if (change === 'target') {
     await page.locator('#inventory-device').fill('device-no-policy');
     await page.locator('#load-inventory').click();
     await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
    }
   } else if (change === 'editor') await page.locator('#layer-proposal').fill('{"keep":"unsaved"}');
   else if (change === 'source') await page.locator('#assignment-source-device').fill('device-c');
   else await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', {configurable: true, get: () => true});
    document.dispatchEvent(new Event('visibilitychange'));
   });
   await expect.poll(() => page.evaluate(() => window.syntheticAssignmentAborts)).toBe(1);
  } finally {
   release();
   if (context.sourceReads) await expect.poll(() => context.sourceCompleted).toBe(1);
  }
  await expect(page.locator('#assignment-source-review')).toBeHidden();
  await expect(page.locator('#assignment-stage')).toBeDisabled();
  await expect(page.locator('#layer-proposal')).toHaveValue(change === 'editor' ? '{"keep":"unsaved"}' : '');
  expect((await state(request)).operations).toBe(0);
 }
});

test('assignment picker rejects foreign expired historical ambiguous and unchanged sources', async ({page, request}) => {
 for (const fault of ['foreign', 'expired', 'historical', 'unassigned', 'multiple', 'missing', 'extra', 'oversized', 'unchanged', 'denied']) {
  const context = await install(page, request);
  const source = clone(context.source);
  if (fault === 'foreign') source.device = 'foreign-device';
  if (fault === 'expired') source.approvalUntilMs = Date.now();
  if (fault === 'historical') source.historical = true;
  if (fault === 'unassigned') Object.assign(source, {state: 'unassigned', revision: 0, hash: '', layers: []});
  if (fault === 'multiple') source.layers.push({...clone(source.layers[0]), id: 'template-extra'});
  if (fault === 'missing') delete source.layers[0].revision;
  if (fault === 'extra') source.layers[0].unexpected = true;
  if (fault === 'oversized') source.layers[0].changes[0].value = 'x'.repeat(262145);
  if (fault === 'unchanged') source.layers[0] = clone(context.target.layers[0]);
  context.sourceReply = async () => fault === 'denied' ? {status: 403} : source;
  await openPicker(page);
  await page.locator('#assignment-source-device').fill('device-b');
  await page.locator('#assignment-source-load').click();
  if (fault === 'denied') await expect(page.locator('#workspace')).toBeHidden();
  else await expect(page.locator('#assignment-source-status')).toHaveText(fault === 'unchanged'
   ? 'Этот шаблон уже назначен выбранному устройству.' : 'Источник не содержит единственного действующего шаблона.');
  await expect(page.locator('#assignment-source-review')).toBeHidden();
  await expect(page.locator('#assignment-stage')).toBeDisabled();
  await expect(page.locator('#layer-proposal')).toHaveValue('');
  expect(context.sourceReads).toBe(1);
  expect((await state(request)).operations).toBe(0);
 }
});

test('assignment choice expires and never overwrites an unsaved proposal or extends approval', async ({page, request}) => {
 await page.clock.install({time: Date.now()});
 const context = await install(page, request);
 await openPicker(page);
 await choose(page);
 await page.clock.fastForward(120001);
 await expect(page.locator('#assignment-stage')).toBeDisabled();
 await expect(page.locator('#assignment-source-status')).toHaveText('Срок выбора истёк. Загрузите шаблон ещё раз.');
 await expect(page.locator('#layer-proposal')).toHaveValue('');
 await choose(page);
 await page.locator('#layer-proposal').fill('{"keep":"unsaved"}');
 await expect(page.locator('#assignment-source-review')).toBeHidden();
 await expect(page.locator('#assignment-source-load')).toBeDisabled();
 await expect(page.locator('#assignment-stage')).toBeDisabled();
 await expect(page.locator('#layer-proposal')).toHaveValue('{"keep":"unsaved"}');
 expect(context.currentTarget.approvalUntilMs).toBe(context.target.approvalUntilMs);
 expect((await state(request)).operations).toBe(0);
});

test('published target refresh uses the captured recipient and distinguishes application outcomes', async ({page, request}) => {
 const context = await install(page, request, {visibleSource: false});
 await openPicker(page);
 await expect(page.locator('#assignment-source-choice option')).toHaveCount(1);
 await choose(page);
 await page.locator('#assignment-stage').click();
 await publish(page);
 await navigate(page, 'Устройства');
 await page.locator('#inventory-device').fill('different-device');
 await navigate(page, 'Публикация');
 context.currentTarget = {...clone(context.target), revision: 8, hash: 'c'.repeat(64), publicationSource: 'different_revision'};
 const before = context.requests.length;
 await page.getByRole('button', {name: 'Проверить применение · device-a', exact: true}).click();
 await expect(page.locator('#inventory-device')).toHaveValue('device-a');
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 expect(context.requests.slice(before).filter(row => row.action === 'configuration.inventory.get').map(row => row.payload.id)).toEqual(['device-a']);
 await expect(page.locator('#inventory-application')).toHaveText('Ожидается выдача желаемой конфигурации.');
 const read = async view => {
  context.currentTarget = view;
  await page.locator('#load-inventory').click();
  await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 };
 const now = Date.now();
 const active = {...clone(context.currentTarget), policyRevision: 24, publicationSource: 'matches_desired',
  activation: {state: 'reported', policyRevision: 24, activePolicyRevision: 24, outcome: 'committed', receivedAtMs: now - 1},
  reportTiming: {observedAtMs: now, validUntilMs: now + 120000}};
 await read({...clone(active), activation: {state: 'awaiting_report', activePolicyRevision: 0}, reportTiming: undefined});
 await expect(page.locator('#inventory-application')).toHaveText('Актуальное подтверждение применения ещё не получено.');
 await read(active);
 await expect(page.locator('#inventory-application')).toHaveText('Желаемая конфигурация применена.');
 await read({...clone(active), activation: {...active.activation, outcome: 'degraded'}});
 await expect(page.locator('#inventory-application')).toHaveText('Желаемая конфигурация применена с ограничениями.');
 await read({...clone(active), activation: {...active.activation, outcome: 'rolled_back', activePolicyRevision: 23}});
 await expect(page.locator('#inventory-application')).toHaveText('Откат на устройстве · активная политика 23');
 const historical = {...clone(active), activation: {...active.activation, state: 'historical'}};
 delete historical.reportTiming;
 await read(historical);
 await expect(page.locator('#inventory-application')).toHaveText('Актуальное подтверждение применения ещё не получено.');
 const noTiming = clone(active); delete noTiming.reportTiming;
 await read(noTiming);
 await expect(page.locator('#inventory-application')).toHaveText('Актуальное подтверждение применения ещё не получено.');
 await read({...clone(active), activation: {...active.activation, receivedAtMs: now + 1}});
 await expect(page.locator('#inventory-application')).toHaveText('Актуальное подтверждение применения ещё не получено.');
 const clock = Date.now();
 await page.clock.install({time: clock});
 await read({...clone(active), approvalUntilMs: clock + 30000,
  activation: {...active.activation, receivedAtMs: clock - 1}, reportTiming: {observedAtMs: clock, validUntilMs: clock + 30000}});
 await expect(page.locator('#inventory-application')).toHaveText('Желаемая конфигурация применена.');
 await page.clock.fastForward(30001);
 await expect(page.locator('#inventory-application')).toHaveText('Срок назначения истёк.');
 expect((await state(request)).calls.filter(action => action === 'configuration.publish')).toHaveLength(1);
 expect(context.requests.some(row => row.action === 'configuration.inventory.get' && row.payload.id === 'different-device')).toBe(false);
});
