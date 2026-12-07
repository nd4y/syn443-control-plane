import {test, expect} from '@playwright/test';
import fs from 'node:fs/promises';
import {syntheticVideo, oversizedVideo} from './chat-video-fixture.js';

const standalone = 'http://127.0.0.1:17850';
const consoleURL = 'http://127.0.0.1:17851';

async function upload(page, surface, files) {
  const prefix = surface === 'console' ? 'support-' : '';
  const element = name => page.locator('#' + prefix + name);
  await page.goto(surface === 'console' ? consoleURL + '/#support-title' : standalone + '/');
  await element('inbox').getByRole('button', {name: /Пользователь/}).click();
  await expect(element('file')).toBeEnabled();
  await element('file').setInputFiles(files.map(([name, buffer]) => ({name, buffer, mimeType: 'video/mp4'})));
  await element('send').click();
  await expect(element('messages').getByRole('button', {name: /^Скачать:/})).toHaveCount(files.length);
  return element;
}

test.describe('Bounded AVC poster with a real browser decoder', () => {
  // The hosted ubuntu-24.04 image already provides Chrome with AVC codecs.
  // Keep the existing strict Chromium shell for the rest of the browser suite.
  test.use({channel: 'chrome'});
  test.beforeEach(async ({request}) => {
    for (const host of [standalone, consoleURL]) {
      expect((await request.post(host + '/fixture/reset', {data: {}})).status()).toBe(200);
    }
  });

  for (const surface of ['standalone', 'console']) {
    test(`AVC MP4 preview renders one verified frame and preserves download on ${surface}`, async ({page}) => {
      await page.addInitScript(() => {
        const nativeDecode = VideoDecoder.prototype.decode;
        window.posterSamples = [];
        VideoDecoder.prototype.decode = function(chunk) {
          window.posterSamples.push({type: chunk.type, bytes: chunk.byteLength});
          return nativeDecode.call(this, chunk);
        };
      });
      const element = await upload(page, surface, [['clip.mp4', syntheticVideo]]);
      const messages = element('messages'), region = element('attachment-preview');
      await messages.getByRole('button', {name: 'Предпросмотр: clip.mp4'}).click();
      const canvas = region.getByRole('img', {name: 'Предпросмотр: clip.mp4'});
      await expect(canvas).toBeVisible();
      const result = await canvas.evaluate(node => ({
        width: node.width, height: node.height,
        pixel: Array.from(node.getContext('2d').getImageData(0,0,1,1).data),
      }));
      expect(result).toMatchObject({width: 160, height: 96});
      // The encoder and browser may apply different YUV conversion matrices.
      const [red, green, blue, alpha] = result.pixel;
      expect(red).toBeGreaterThan(190);
      expect(green).toBeGreaterThan(40);
      expect(green).toBeLessThan(100);
      expect(blue).toBeLessThan(60);
      expect(alpha).toBe(255);
      expect(await page.evaluate(() => window.posterSamples)).toEqual([{type: 'key', bytes: 69}]);
      await region.getByRole('button', {name: 'Закрыть предпросмотр'}).click();
      await expect(canvas).toHaveCount(0);
      await messages.getByRole('button', {name: /^Скачать: clip/}).click();
      const download = page.waitForEvent('download');
      await element('download-ready').getByRole('link', {name: 'Сохранить файл: clip.mp4'}).click();
      expect(await fs.readFile(await (await download).path())).toEqual(syntheticVideo);
    });

    test(`AVC MP4 preview rejects limits and unsupported codec before decoding on ${surface}`, async ({page}) => {
      await page.addInitScript(() => {
        window.posterConfigs = 0;
        window.posterDecodes = 0;
        VideoDecoder.isConfigSupported = async () => {
          window.posterConfigs++;
          return {supported: false};
        };
        VideoDecoder.prototype.decode = () => { window.posterDecodes++; };
      });
      const large = Buffer.alloc(1024 * 1024 + 1);
      syntheticVideo.copy(large);
      const element = await upload(page, surface, [
        ['oversized-bytes.mp4', large],
        ['oversized-frame.mp4', oversizedVideo],
        ['unsupported-codec.mp4', syntheticVideo],
      ]);
      const messages = element('messages'), preview = element('attachment-preview');
      await expect(messages.getByRole('button', {name: 'Предпросмотр: oversized-bytes.mp4'})).toHaveCount(0);
      await messages.getByRole('button', {name: 'Предпросмотр: oversized-frame.mp4'}).click();
      await expect(element('status')).toContainText('Предпросмотр MP4 недоступен');
      expect(await page.evaluate(() => window.posterConfigs)).toBe(0);
      await messages.getByRole('button', {name: 'Предпросмотр: unsupported-codec.mp4'}).click();
      await expect.poll(() => page.evaluate(() => window.posterConfigs)).toBe(1);
      await expect(preview).toBeHidden();
      expect(await page.evaluate(() => window.posterDecodes)).toBe(0);
      await expect(messages.getByRole('button', {name: /^Скачать: unsupported-codec/})).toBeVisible();
    });

    test(`AVC MP4 preview closes a pending decoder when leaving chat on ${surface}`, async ({page}) => {
      await page.addInitScript(() => {
        const NativeDecoder = window.VideoDecoder;
        const nativeFrameClose = VideoFrame.prototype.close;
        window.posterClosed = 0;
        window.posterFrameClosed = 0;
        VideoFrame.prototype.close = function() {
          window.posterFrameClosed++;
          nativeFrameClose.call(this);
        };
        window.VideoDecoder = class extends NativeDecoder {
          constructor(options) {
            super({...options, output: frame => {
              window.releasePosterFixture = () => options.output(frame);
            }});
          }
          flush() {
            return super.flush().then(() => new Promise(resolve => { window.releasePosterFlush = resolve; }));
          }
          close() {
            window.posterClosed++;
            super.close();
          }
        };
      });
      const element = await upload(page, surface, [['pending.mp4', syntheticVideo]]);
      await element('messages').getByRole('button', {name: 'Предпросмотр: pending.mp4'}).click();
      await page.waitForFunction(() => typeof window.releasePosterFixture === 'function');
      if (surface === 'console') {
        await page.getByRole('link', {name: 'Устройства', exact: true}).click();
        await expect(element('title')).toBeHidden();
      } else {
        await page.evaluate(() => {
          Object.defineProperty(document, 'hidden', {configurable: true, value: true});
          document.dispatchEvent(new Event('visibilitychange'));
        });
      }
      await expect.poll(() => page.evaluate(() => window.posterClosed)).toBe(1);
      await page.evaluate(() => {
        window.releasePosterFixture();
        window.releasePosterFlush?.();
      });
      await expect.poll(() => page.evaluate(() => window.posterFrameClosed)).toBe(1);
      await expect(element('attachment-preview').getByRole('img')).toHaveCount(0);
    });
  }
});
