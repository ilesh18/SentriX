import { useEffect, useState } from 'react';
import { apiService } from '../services/api';
import { HealthStatus } from '../types';

export function useBackendHealth() {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [isOnline, setIsOnline] = useState<boolean>(false);
  const [isChecking, setIsChecking] = useState<boolean>(true);

  useEffect(() => {
    let mounted = true;

    async function checkHealth() {
      try {
        const data = await apiService.getHealth();
        if (mounted) {
          setHealth(data);
          setIsOnline(data.status === 'healthy');
        }
      } catch {
        if (mounted) {
          setHealth(null);
          setIsOnline(false);
        }
      } finally {
        if (mounted) {
          setIsChecking(false);
        }
      }
    }

    checkHealth();
    const interval = setInterval(checkHealth, 30000);
    return () => {
      mounted = false;
      clearInterval(interval);
    };
  }, []);

  return { health, isOnline, isChecking };
}
