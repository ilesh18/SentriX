import { ReactNode } from 'react';
import { Sidebar } from './Sidebar';

interface MainLayoutProps {
  children: ReactNode;
}

export function MainLayout({ children }: MainLayoutProps) {
  return (
    <div className="flex min-h-screen bg-obsidian text-zinc-100">
      <Sidebar />
      <div className="flex flex-1 flex-col overflow-x-hidden">{children}</div>
    </div>
  );
}
