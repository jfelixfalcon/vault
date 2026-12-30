import { Sun, Moon, Monitor } from 'lucide-react';
import type { ThemeMode } from '../theme';

interface ThemeToggleProps {
  theme: ThemeMode;
  onChange: (mode: ThemeMode) => void;
}

export function ThemeToggle({ theme, onChange }: ThemeToggleProps) {
  const options: { id: ThemeMode; label: string; icon: React.ReactNode }[] = [
    { id: 'light', label: 'Light theme', icon: <Sun className="w-3.5 h-3.5" /> },
    { id: 'system', label: 'System theme', icon: <Monitor className="w-3.5 h-3.5" /> },
    { id: 'dark', label: 'Dark theme', icon: <Moon className="w-3.5 h-3.5" /> },
  ];

  return (
    <div
      className="inline-flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-neutral-800 border border-slate-200/80 dark:border-neutral-700/80"
      role="group"
      aria-label="Color theme"
    >
      {options.map((opt) => {
        const active = theme === opt.id;
        return (
          <button
            key={opt.id}
            type="button"
            title={opt.label}
            aria-label={opt.label}
            onClick={() => onChange(opt.id)}
            className={`p-1.5 rounded-md transition cursor-pointer ${
              active
                ? 'bg-white dark:bg-neutral-700 text-indigo-600 dark:text-neutral-100 shadow-2xs'
                : 'text-slate-500 dark:text-neutral-400 hover:text-slate-800 dark:hover:text-neutral-200'
            }`}
          >
            {opt.icon}
          </button>
        );
      })}
    </div>
  );
}
