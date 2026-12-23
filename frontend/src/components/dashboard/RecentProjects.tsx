import { Link } from 'react-router-dom';
import { Card } from '../common/Card';
import { Badge } from '../common/Badge';
import { Project } from '../../types';

interface RecentProjectsProps {
  projects: Project[];
}

export function RecentProjects({ projects }: RecentProjectsProps) {
  return (
    <Card>
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold text-zinc-100">Recent Projects</h2>
        <Link
          to="/projects"
          className="text-xs font-medium text-accent hover:underline"
        >
          View all
        </Link>
      </div>

      <div className="mt-4 overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-border text-xs uppercase tracking-wider text-zinc-500">
              <th className="pb-2 font-medium">Project</th>
              <th className="pb-2 font-medium">Source</th>
              <th className="pb-2 font-medium">Status</th>
              <th className="pb-2 font-medium">Last Scan</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {projects.map((project) => (
              <tr key={project.id}>
                <td className="py-3 font-mono text-xs text-zinc-200">
                  {project.name}
                </td>
                <td className="py-3 text-xs text-zinc-400">
                  {project.source_type}
                </td>
                <td className="py-3">
                  <Badge
                    variant={project.status === 'active' ? 'accent' : 'neutral'}
                  >
                    {project.status}
                  </Badge>
                </td>
                <td className="py-3 font-mono text-xs text-zinc-500">
                  {project.last_scan_at
                    ? new Date(project.last_scan_at).toLocaleDateString()
                    : 'Not scanned'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
