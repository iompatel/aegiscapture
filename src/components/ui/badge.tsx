import type { HTMLAttributes } from 'react';
import { cn } from '@/lib/utils';

export type BadgeVariant = 'info' | 'success' | 'warning' | 'critical' | 'neutral';

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant;
}

const variantClasses: Record<BadgeVariant, string> = {
  info: 'badge-info',
  success: 'badge-success',
  warning: 'badge-warning',
  critical: 'badge-critical',
  neutral: 'badge-neutral',
};

export function Badge({ className, variant = 'neutral', ...props }: BadgeProps) {
  return (
    <span className={cn('badge', variantClasses[variant], className)} {...props} />
  );
}