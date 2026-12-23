const fs = require('node:fs');
const assert = require('node:assert/strict');
const { chromium } = require('playwright');

(async () => {
  const fixture = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const browser = await chromium.launch({
    headless: true,
    executablePath: fixture.chromeExecutable,
    args: ['--no-sandbox'],
  });
  try {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    await context.addCookies([{
      name: '__Host-harbor-bff', value: fixture.sessionCookie,
      url: fixture.baseURL, secure: true, httpOnly: true, sameSite: 'Strict',
    }]);
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.route('**/mfa/factors', route => route.fulfill({ status: 403 }));
    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
        hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
      },
    });
    await cdp.send('WebAuthn.addCredential', { authenticatorId, credential: {
      credentialId: fixture.credentialId,
      isResidentCredential: false,
      rpId: fixture.rpId,
      privateKey: fixture.privateKey,
      signCount: 0,
    }});

    await page.goto(`${fixture.baseURL}/security/recovery`);
    await assert.doesNotReject(() => page.getByRole('heading', { name: 'Business owner protection' }).waitFor());
    await page.getByText('Add and verify a distinct second email to continue.').waitFor();
    await page.screenshot({ path: 'testdata/owner_recovery_before.png', fullPage: true });

    // Maybe later only hides the prompt. The persisted policy remains email.
    await page.getByRole('button', { name: 'Maybe later' }).click();
    await page.getByText('Setup deferred. Your existing recovery policy is unchanged').waitFor();
    const stateResponse = await page.evaluate(async () => {
      const response = await fetch('/security/recovery/state');
      return { cacheControl: response.headers.get('cache-control'), state: await response.json() };
    });
    assert.match(stateResponse.cacheControl || '', /no-store/i);
    const skipped = stateResponse.state;
    assert.equal(skipped.policy, 'email');
    assert.equal(skipped.has_backup, false);
    assert.equal(skipped.authenticator_factor_id, fixture.activeFactorId);
    await page.getByRole('button', { name: 'Return to owner recovery setup' }).click();
    await page.getByText('Add and verify a distinct second email to continue.').waitFor();

    await page.locator('#backup-email').fill(`backup-${Date.now()}@example.com`);
    await page.getByRole('button', { name: 'Send verification code' }).click();
    await page.getByText(/Enter the code sent/).waitFor();
    let mail, match;
    for (let attempt = 0; attempt < 50; attempt++) {
      mail = await page.evaluate(async () => (await fetch('/__fixture/mail/latest')).json());
      match = mail.body.match(/\b(\d{8})\b/);
      if (match) break;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.ok(match, 'captured local mail must contain the verification code');
    await page.locator('#backup-code').fill(match[1]);
    await page.getByRole('button', { name: 'Verify address' }).click();
    await page.getByText('Address verified. Confirm the exact change with your passkey.').waitFor();

    const assertionBegin = page.waitForResponse(r => r.url().endsWith('/security/recovery/owner/assertion/begin'));
    await page.getByRole('button', { name: 'Confirm two-email recovery with passkey' }).click();
    const beginResponse = await assertionBegin;
    assert.equal(beginResponse.status(), 200, await beginResponse.text());
    assert.match(await beginResponse.headerValue('set-cookie') || '', /__Host-harbor-owner-assertion/);
    try { await page.getByText('Two-email recovery is enabled. Sign in again to return to Harbor Cloud.').waitFor({ timeout: 15000 }); }
    catch (e) { console.error('owner state:', await page.locator('#owner-state').innerText(), 'owner error:', await page.locator('#owner-error').innerText()); throw e; }
    await page.getByRole('link', { name: 'Return to Harbor Cloud' }).waitFor();
    assert.match(await page.getByRole('link', { name: 'Return to Harbor Cloud' }).getAttribute('href'), /^\/signin\?return_to=/);
    await page.screenshot({ path: 'testdata/owner_recovery_enabled.png', fullPage: true });

    const pending = await page.evaluate(async factorId => (await fetch('/security/recovery/authenticator/assertion/begin', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ factor_id: factorId }),
    })).status, fixture.pendingFactorId);
    assert.equal(pending, 409, 'pending TOTP cannot be opted into recovery');

    const prepared = await page.evaluate(async () => (await fetch('/__fixture/prepare-auth-consent', { method: 'POST' })).status);
    assert.equal(prepared, 201);
    await page.getByRole('button', { name: 'Enable with passkey' }).click();
    await page.waitForFunction(() => document.getElementById('authenticator-recovery-status').textContent.includes('Authenticator recovery is enabled. Sign in again to refresh your session.'));
    const invalidation = await page.evaluate(async () => (await fetch('/__fixture/check-auth-consent')).status);
    assert.equal(invalidation, 204, 'consent must cancel an in-flight recovery request and stale the old token');

    const codeFinish = page.waitForResponse(r => r.url().endsWith('/security/recovery/codes/assertion/finish'));
    await page.getByRole('button', { name: 'Create or replace account recovery codes' }).click();
    const codeFinishResponse = await codeFinish;
    assert.equal(codeFinishResponse.status(), 200);
    assert.match(codeFinishResponse.headers()['cache-control'] || '', /no-store/i);
    await page.getByText('Save this set now, then enter one code to replace your current set. Your current codes still work until you confirm.').waitFor();
    const firstSet = await page.locator('#account-recovery-code-list li').allTextContents();
    assert.equal(firstSet.length, 10);
    await page.locator('#recovery-code-confirmation').fill('WRONG-CODE');
    await page.getByRole('button', { name: 'Confirm and replace codes' }).click();
    await page.getByText('That code could not be confirmed. Your current codes remain valid. Check the code or start again.').waitFor();
    await page.locator('#recovery-code-confirmation').fill(firstSet[0]);
    await page.getByRole('button', { name: 'Confirm and replace codes' }).click();
    await page.getByText('Your new account recovery codes are ready. The code you entered was used for confirmation.').waitFor();
    await page.getByRole('button', { name: 'Create or replace account recovery codes' }).click();
    await page.getByText('Save this set now, then enter one code to replace your current set. Your current codes still work until you confirm.').waitFor();
    const secondSet = await page.locator('#account-recovery-code-list li').allTextContents();
    assert.equal(secondSet.length, 10);
    assert.notDeepEqual(secondSet, firstSet, 'staged code set must differ from the saved set');
    await page.locator('#recovery-code-confirmation').fill(secondSet[0]);
    await page.getByRole('button', { name: 'Confirm and replace codes' }).click();
    await page.getByText('Your new account recovery codes are ready. The code you entered was used for confirmation.').waitFor();
    await page.getByRole('link', { name: 'Return to Harbor Cloud' }).waitFor();
    assert.deepEqual(errors, [], `browser errors: ${errors.join('; ')}`);
    console.log('PASS: owner settings, active-factor consent, and fresh passkey confirmation for account recovery code issuance and rotation');
  } finally {
    await browser.close();
  }
})().catch(err => { console.error(err); process.exitCode = 1; });
