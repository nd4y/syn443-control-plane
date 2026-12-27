import {expect, test} from '@playwright/test';
import {prepareDeviceRestore} from '../internal/chatweb/assets/control/layer-merge.js';

const origin = 'http://127.0.0.1:17851';
const dnsPath = '/network/dnsStrategy';
const dns = value => ({path: dnsPath, operation: 'set', value});

function history(now) {
 const change = {id: 'device-a', kind: 'device', revision: 4, priority: 0, changes: [dns('ipv4_only')], permissions: []};
 const group = {id: 'group-current', kind: 'group', revision: 3, priority: 10, changes: [], permissions: []};
 const template = {id: 'template-current', kind: 'template', revision: 2, priority: 0, changes: [], permissions: []};
 const effective = value => ({
  document: {network: {dnsStrategy: value}},
  fields: {[dnsPath]: {kind: 'device', layerId: change.id, revision: change.revision}},
  restrictions: [],
 });
 const common = {
  device: change.id, owner: 'synthetic-user', state: 'assigned', mode: 'wifi',
  currentRevision: 7, historical: true, approvalUntilMs: now + 3600000,
 };
 const prior = {...common, revision: 6, hash: 'b'.repeat(64), approvalUntilMs: now - 1, state: 'expired',
  layers: [{...template, id: 'template-prior', revision: 1}, group, change], effective: effective('ipv4_only')};
 const head = {...common, revision: 7, hash: 'a'.repeat(64), previous: {revision: 6, hash: prior.hash},
  layers: [template, group, {...change, revision: 5, changes: [dns('prefer_ipv4')]}], effective: effective('prefer_ipv4')};
 return {head, prior};
}

test('device restore stages prior settings under the current assignment and lease', () => {
 const now = 1800000000000, {head, prior} = history(now);
 const result = prepareDeviceRestore(head, prior, now);
 expect(result).toEqual([prior.layers[0], head.layers[1], {...head.layers[2], revision: 6, changes: [dns('ipv4_only')]}]);
 expect(head.layers[2].changes).toEqual([dns('prefer_ipv4')]);
 expect(prior.layers[2].revision).toBe(4);
});

test('device restore rejects another authority, a changed shared head, or a historical permission change', () => {
 const now = 1800000000000;
 for (const fault of ['owner', 'nextHead', 'hash', 'group', 'templateRevision', 'permission', 'algorithm', 'expired']) {
  const {head, prior} = history(now);
  if (fault === 'owner') prior.owner = 'different-owner';
  if (fault === 'nextHead') prior.currentRevision++;
  if (fault === 'hash') prior.hash = 'c'.repeat(64);
  if (fault === 'group') prior.layers[1] = {...prior.layers[1], revision: 8};
  if (fault === 'templateRevision') prior.layers[0].id = head.layers[0].id;
  if (fault === 'permission') prior.layers[2].permissions = [{path: dnsPath, mode: 'deny'}];
  if (fault === 'algorithm') prior.effective.document.network.routeFailover = {decisionProgram: {revision: 1}};
  if (fault === 'expired') head.approvalUntilMs = now;
  expect(prepareDeviceRestore(head, prior, now), fault).toBeNull();
 }
});

async function openRestore(page, request, {denyPreviousAfterReview = false} = {}) {
 await request.post(origin + '/fixture/reset', {data: {}});
 await page.setViewportSize({width: 390, height: 844});
 const {head, prior} = history(Date.now());
 let priorReads = 0;
 await page.route('**/control/action', async route => {
  const {action, payload} = route.request().postDataJSON();
  if (action === 'configuration.inventory.get' && payload.id === head.device) {
   return route.fulfill({json: {...head, historical: false, policyRevision: 23, publicationSource: 'matches_desired'}});
  }
  if (action === 'configuration.history.get') {
   if (payload.revision === head.revision) return route.fulfill({json: head});
   if (++priorReads > 1 && denyPreviousAfterReview) return route.fulfill({status: 403, body: '{}'});
   return route.fulfill({json: prior});
  }
  return route.continue();
 });
 await page.goto(origin + '/#inventory-title');
 await expect(page.locator('#load-inventory')).toBeEnabled();
 await page.locator('#inventory-device').fill(head.device);
 await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-status')).toHaveText('Конфигурация загружена.');
 await page.locator('#inventory-history summary').click();
 await page.locator('#inventory-history-load').click();
 const restore = page.getByRole('button', {name: 'Вернуть настройки устройства'});
 await expect(restore).toBeEnabled();
 await restore.click();
 return {head, prior, predecessorReads: () => priorReads};
}

test('mobile device restore goes through a new saved draft, reviewed recipients and explicit publication', async ({page, request}) => {
 const {head, prior} = await openRestore(page, request);
 const editor = page.locator('#layer-proposal');
 await expect(editor).toBeVisible();
 await expect(editor).toBeFocused();
 await expect(editor).toBeInViewport();
 const draft = JSON.parse(await editor.inputValue());
 expect(draft).toMatchObject({targetKind: 'device', targetId: head.device, approvalUntilMs: head.approvalUntilMs});
 expect(draft.bundles).toEqual([{device: head.device, baseRevision: head.revision, baseHash: head.hash,
  layers: [prior.layers[0], head.layers[1], {...prior.layers[2], revision: 6}]}]);
 await expect(page.locator('#layer-publish')).toBeDisabled();
 await page.locator('#layer-save').click();
 await expect(page.locator('#layer-version')).toHaveText('Сохранённая версия слоёв: 1');
 await page.locator('#layer-preview').click();
 const poll = page.locator('#layer-poll');
 await expect(poll).toBeEnabled();
 await poll.click();
 await expect(page.locator('#layer-review')).toBeVisible();
 await expect(page.locator('#layer-publish')).toBeDisabled();
 await page.locator('#layer-confirm').check();
 await page.locator('#layer-publish').click();
 await expect(poll).toBeEnabled();
 await poll.click();
 await expect(page.locator('#layer-result')).toContainText('Активация Android ещё не подтверждена.');
 const state = await (await request.post(origin + '/fixture/state', {data: {}})).json();
 expect(state.calls.filter(call => call === 'configuration.publish')).toHaveLength(1);
});

test('mobile device restore rechecks predecessor access before staging a draft', async ({page, request}) => {
 const result = await openRestore(page, request, {denyPreviousAfterReview: true});
 await expect(page.locator('#workspace')).toBeHidden();
 await expect(page.locator('#status')).toContainText('Доступ отозван или недостаточно прав.');
 expect(result.predecessorReads()).toBe(2);
 await expect(page.locator('#inventory-history-device-restore')).toBeHidden();
 await expect(page.locator('#layer-proposal')).toHaveValue('');
 const state = await (await request.post(origin + '/fixture/state', {data: {}})).json();
 expect(state.operations).toBe(0);
 expect(state.calls).not.toContain('configuration.publish');
});

test('desired application stays expired when lease expires during rendering', async ({page, request}) => {
 await request.post(origin + '/fixture/reset', {data: {}});
 const observedAtMs = Date.now(), expires = observedAtMs + 30000;
 const {head} = history(observedAtMs);
 await page.route('**/control/action', async route => {
  const {action, payload} = route.request().postDataJSON();
  if (action !== 'configuration.inventory.get' || payload.id !== head.device) return route.continue();
  return route.fulfill({json: {...head, historical: false, approvalUntilMs: expires, policyRevision: 23,
   publicationSource: 'matches_desired', reportTiming: {observedAtMs, validUntilMs: expires},
   activation: {state: 'reported', policyRevision: 23, activePolicyRevision: 23, outcome: 'committed', receivedAtMs: observedAtMs},
  }});
 });
 await page.goto(origin + '/#inventory-title');
 await expect(page.locator('#load-inventory')).toBeEnabled();
 await page.evaluate(() => {
  const output = document.getElementById('inventory-application');
  const content = Object.getOwnPropertyDescriptor(Node.prototype, 'textContent');
  const clock = Date.now;
  let advance = 0;
  Date.now = () => clock() + advance;
  Object.defineProperty(output, 'textContent', {
   get() { return content.get.call(this); },
   set(value) {
    content.set.call(this, value);
    if (value) advance = 45000;
   },
  });
 });
 await page.locator('#inventory-device').fill(head.device);
 await page.locator('#load-inventory').click();
 await expect(page.locator('#inventory-application')).toHaveText('Срок назначения истёк.');
});
