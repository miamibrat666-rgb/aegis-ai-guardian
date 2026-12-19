const assert = require('node:assert/strict');
const { chromium } = require('playwright');

(async () => {
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage();
    await page.addInitScript(() => {
      class MockUtterance {
        constructor(text) { this.text = text; this.rate = 1; this.pitch = 1; this.voice = null; }
      }
      const mock = {
        calls: [],
        cancelCount: 0,
        onvoiceschanged: null,
        getVoices() { return [{ name: 'AEGIS test voice', lang: 'en-US', default: true }]; },
        speak(utterance) { this.calls.push(utterance.text); if (utterance.onstart) utterance.onstart(); },
        cancel() { this.cancelCount += 1; }
      };
      Object.defineProperty(window, 'speechSynthesis', { configurable: true, value: mock });
      window.SpeechSynthesisUtterance = MockUtterance;
      window.__aegisSpeechMock = mock;
    });

    await page.goto('http://127.0.0.1:4173/', { waitUntil: 'load' });
    const welcome = page.locator('.aegis-welcome');
    const avatar = welcome.locator('#aegisAvatar');
    const mouth = avatar.locator('.mouth');
    assert.equal(await avatar.isVisible(), true, 'AEGIS face should render');
    const bounds = await avatar.boundingBox();
    assert.ok(bounds && bounds.width > 0 && bounds.height > 0, 'AEGIS face should have visible dimensions');
    assert.equal(await mouth.count(), 1, 'avatar should contain an animated mouth');

    await welcome.getByRole('button', { name: 'Enable spoken welcome' }).click();
    assert.equal((await avatar.getAttribute('class')).includes('speaking'), true,
      'avatar should animate when speech starts');
    assert.equal(await page.evaluate(() => window.__aegisSpeechMock.calls.length), 1,
      'enabling voice should request a spoken welcome');

    await page.evaluate(() => window.dispatchEvent(new CustomEvent('aegis:authenticated-login', {
      detail: { displayName: 'Test Operator' }
    })));
    const greeting = await welcome.locator('#aegisLoginGreeting').textContent();
    assert.match(greeting, /Welcome back, Test Operator/, 'successful-login event should update the greeting');
    const spoken = await page.evaluate(() => window.__aegisSpeechMock.calls.at(-1));
    assert.match(spoken, /Welcome back, Test Operator/, 'login greeting should be sent to speech synthesis');

    await welcome.getByRole('button', { name: 'Stop voice' }).click();
    assert.equal((await avatar.getAttribute('class')).includes('speaking'), false,
      'stop control should stop the speaking animation');
    assert.ok(await page.evaluate(() => window.__aegisSpeechMock.cancelCount) >= 1,
      'stop control should cancel speech');

    await welcome.getByRole('button', { name: 'Disable spoken welcome' }).click();
    const callsBefore = await page.evaluate(() => window.__aegisSpeechMock.calls.length);
    await page.evaluate(() => window.dispatchEvent(new CustomEvent('aegis:authenticated-login', {
      detail: { displayName: 'Voice Disabled' }
    })));
    assert.equal(await page.evaluate(() => window.__aegisSpeechMock.calls.length), callsBefore,
      'login should not speak after the user disables voice');

    console.log('PASS: avatar renders; login greeting updates; speech is requested; speaking animation and stop control work; opt-out is respected.');
    console.log('NOTE: speech engine is mocked. This test does not verify physical speaker output or real account authentication.');
  } finally {
    await browser.close();
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
