import { test, expect } from '@playwright/test';

test('SENTRIX Command Centre live 6-agent lifecycle', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByText('SENTRIX Command Centre')).toBeVisible();
  await expect(page.getByText('6-Agent Execution Status')).toBeVisible();

  for (const agent of [
    'Recon Agent',
    'Attack Agent',
    'Sentinel Agent',
    'Investigator Agent',
    'Defender Agent',
    'Forensics Agent',
  ]) {
    await expect(page.getByText(agent, { exact: true })).toBeVisible();
  }

  // Authorize and run simulation against reverse-proxy
  const urlInput = page.locator('input[type="url"]');
  await urlInput.fill('http://reverse-proxy:8081');
  await page.getByLabel('Authorized local target').check();
  await page.getByRole('button', { name: 'Run Simulation' }).click();

  // Wait for simulation completion (Defender is either awaiting_approval or completed)
  await expect(page.getByText('awaiting_approval').or(page.getByText('No defensive actions proposed yet.'))).toBeVisible({ timeout: 45000 });
  await expect(page.getByText('Reconnaissance Attack Surface')).toBeVisible();
  await expect(page.getByText('Digital Forensics & Reports')).toBeVisible();

  // Approve Defender action if button is visible
  const approveBtn = page.getByRole('button', { name: 'Approve Defence' });
  if (await approveBtn.isVisible()) {
    await approveBtn.click();
    await expect(page.getByText('APPLIED_AND_VERIFIED').first()).toBeVisible({ timeout: 15000 });
  }
});
