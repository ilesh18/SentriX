import {
  AlertOctagon,
  AlertTriangle,
  FolderGit2,
  ScanSearch,
} from 'lucide-react';
import { Header } from '../components/layout/Header';
import { StatCard } from '../components/common/StatCard';
import { SampleDataBanner } from '../components/common/SampleDataBanner';
import { SecurityPosture } from '../components/dashboard/SecurityPosture';
import { RecentActivity } from '../components/dashboard/RecentActivity';
import { RecentProjects } from '../components/dashboard/RecentProjects';
import { SAMPLE_ACTIVITY, SAMPLE_PROJECTS, SAMPLE_SCANS } from '../lib/sampleData';

export function OverviewPage() {
  const totalCritical = SAMPLE_SCANS.reduce(
    (sum, scan) => sum + (scan.summary?.critical ?? 0),
    0
  );
  const totalHigh = SAMPLE_SCANS.reduce(
    (sum, scan) => sum + (scan.summary?.high ?? 0),
    0
  );

  return (
    <>
      <Header
        title="Overview Dashboard"
        subtitle="Autonomous security engineering posture and recent activity"
      />
      <main className="flex-1 space-y-6 p-6">
        <SampleDataBanner />

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <StatCard
            label="Total Projects"
            value={SAMPLE_PROJECTS.length}
            icon={FolderGit2}
            hint="Sample connected repos"
            accent
          />
          <StatCard
            label="Scans Completed"
            value={SAMPLE_SCANS.length}
            icon={ScanSearch}
            hint="Sample assessments"
          />
          <StatCard
            label="Critical Vulnerabilities"
            value={totalCritical}
            icon={AlertOctagon}
            hint="Requires immediate triage"
          />
          <StatCard
            label="High-Risk Vulnerabilities"
            value={totalHigh}
            icon={AlertTriangle}
            hint="Elevated exploitability"
          />
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <SecurityPosture />
          <RecentActivity items={SAMPLE_ACTIVITY} />
        </div>

        <RecentProjects projects={SAMPLE_PROJECTS} />
      </main>
    </>
  );
}
