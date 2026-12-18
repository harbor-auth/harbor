const fs = require('node:fs');
const assert = require('node:assert/strict');
const path = require('node:path');
const { chromium } = require('playwright');

const successCopy = 'Recovery canceled. Your passkey was not changed.';
const failureCopy = 'We couldn’t cancel this request. It may have expired or already been used.';

(async () => {
  const fixture = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const browser = await chromium.launch({
    headless: true,
    executablePath: fixture.chromeExecutable,
    args: ['--no-sandbox'],
  });
  try {
    // A client supplied proxy header must be replaced by Hot's configured value.
    const context = await browser.newContext({
      extraHTTPHeaders: { 'X-Harbor-Recovery-Proxy': 'browser-supplied-value' },
    });
    const capture = async (page, name) => {
      await page.screenshot({ path: path.join(fixture.screenshotDir, name), fullPage: true });
    };

    const successPage = await context.newPage({ viewport: { width: 1365, height: 900 } });
    const previewResponse = await successPage.goto(`${fixture.hotURL}/recovery/cancel-confirmation?token=${encodeURIComponent(fixture.validToken)}`);
    assert.equal(previewResponse.status(), 200);
    await successPage.getByRole('heading', { name: 'Cancel this recovery request?' }).waitFor();
    assert.equal(await successPage.locator('#cancel-status').innerText(), '');
    assert.equal(await successPage.locator('input[name="confirmation_token"]').inputValue(), fixture.validToken);
    assert.equal(await successPage.evaluate(() => window.recoveryTokenInjected || false), false);
    await capture(successPage, 'recovery_cancel_preview_desktop.png');
    await successPage.setViewportSize({ width: 390, height: 844 });
    await capture(successPage, 'recovery_cancel_preview_mobile.png');

    await successPage.setViewportSize({ width: 1365, height: 900 });
    const successResponse = successPage.waitForResponse(response =>
      response.request().method() === 'POST' && response.url().endsWith('/recovery/cancel-confirmation'));
    await successPage.getByRole('button', { name: 'Cancel recovery' }).click();
    const confirmed = await successResponse;
    assert.equal(confirmed.status(), 202);
    assert.deepEqual(await confirmed.json(), { status: 'processed' });
    await successPage.getByRole('status').getByText(successCopy).waitFor();
    assert.equal(await successPage.locator('#cancel-button').isDisabled(), true);
    await capture(successPage, 'recovery_cancel_success_desktop.png');
    await successPage.setViewportSize({ width: 390, height: 844 });
    await capture(successPage, 'recovery_cancel_success_mobile.png');

    const failurePage = await context.newPage({ viewport: { width: 1365, height: 900 } });
    const failedPreview = await failurePage.goto(`${fixture.hotURL}/recovery/cancel-confirmation?token=${encodeURIComponent(fixture.invalidToken)}`);
    assert.equal(failedPreview.status(), 200);
    await failurePage.getByRole('heading', { name: 'Cancel this recovery request?' }).waitFor();
    await capture(failurePage, 'recovery_cancel_failure_preview_desktop.png');
    await failurePage.setViewportSize({ width: 390, height: 844 });
    await capture(failurePage, 'recovery_cancel_failure_preview_mobile.png');
    await failurePage.setViewportSize({ width: 1365, height: 900 });
    const failureResponse = failurePage.waitForResponse(response =>
      response.request().method() === 'POST' && response.url().endsWith('/recovery/cancel-confirmation'));
    await failurePage.getByRole('button', { name: 'Cancel recovery' }).click();
    const failed = await failureResponse;
    assert.equal(failed.ok(), false);
    await failurePage.getByRole('alert').getByText(failureCopy).waitFor();
    assert.equal(await failurePage.locator('#cancel-status').innerText(), failureCopy);
    assert.equal(await failurePage.locator('#cancel-button').isDisabled(), false);
    await capture(failurePage, 'recovery_cancel_failure_desktop.png');
    await failurePage.setViewportSize({ width: 390, height: 844 });
    await capture(failurePage, 'recovery_cancel_failure_mobile.png');

    console.log('PASS: Hot to Management cancellation preview, valid POST confirmation, invalid-token failure, and desktop/mobile Chromium captures');
  } finally {
    await browser.close();
  }
})().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
