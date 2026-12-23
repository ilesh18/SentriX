import { useState } from 'react';
import { Header } from '../components/layout/Header';
import { Card } from '../components/common/Card';
import { Badge } from '../components/common/Badge';

export function SettingsPage() {
  const [isolatedSandboxOnly, setIsolatedSandboxOnly] = useState(true);
  const [autoRedactSecrets, setAutoRedactSecrets] = useState(true);

  return (
    <>
      <Header
        title="Settings"
        subtitle="Security engineering preferences and platform configuration"
      />
      <main className="flex-1 space-y-6 p-6">
        <Card>
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-zinc-100">
              Organization Profile
            </h2>
            <Badge variant="neutral">Placeholder</Badge>
          </div>
          <p className="mt-2 text-xs text-zinc-400">
            Workspace identity, team roles, and SSO configuration will be
            available in a future release.
          </p>
        </Card>

        <Card>
          <h2 className="text-sm font-semibold text-zinc-100">
            Security Preferences
          </h2>
          <div className="mt-4 space-y-4">
            <label className="flex items-center justify-between gap-4">
              <div>
                <p className="text-sm text-zinc-200">
                  Enforce Isolated Sandbox Execution
                </p>
                <p className="text-xs text-zinc-500">
                  Treat all uploaded repositories as untrusted data; never
                  execute code on host.
                </p>
              </div>
              <input
                type="checkbox"
                checked={isolatedSandboxOnly}
                onChange={(e) => setIsolatedSandboxOnly(e.target.checked)}
                className="h-4 w-4 accent-emerald-600"
              />
            </label>

            <label className="flex items-center justify-between gap-4">
              <div>
                <p className="text-sm text-zinc-200">
                  Redact Secrets in Logs & Reports
                </p>
                <p className="text-xs text-zinc-500">
                  Automatically mask detected tokens and credentials in
                  structured output.
                </p>
              </div>
              <input
                type="checkbox"
                checked={autoRedactSecrets}
                onChange={(e) => setAutoRedactSecrets(e.target.checked)}
                className="h-4 w-4 accent-emerald-600"
              />
            </label>
          </div>
        </Card>

        <Card>
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-zinc-100">
              Integrations
            </h2>
            <Badge variant="neutral">Coming Soon</Badge>
          </div>
          <p className="mt-2 text-xs text-zinc-400">
            GitHub App, LLM provider endpoints, and webhook notifications are
            managed via backend environment variables in this foundation build.
          </p>
        </Card>
      </main>
    </>
  );
}
