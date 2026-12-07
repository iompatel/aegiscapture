import { forwardRef, type ButtonHTMLAttributes } from 'react';
import { cn } from '@/lib/utils';

export interface ToggleProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'onChange'> {
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  size?: 'sm' | 'md';
}

export const Toggle = forwardRef<HTMLButtonElement, ToggleProps>(
  ({ className, checked, onCheckedChange, size = 'md', disabled, ...props }, ref) => {
    const sizeClass = size === 'sm' ? 'w-10 h-5' : 'w-12 h-6';
    const thumbClass = size === 'sm' ? 'w-4 h-4' : 'w-5 h-5';
    const translateClass = size === 'sm' ? 'translate-x-5' : 'translate-x-6';
    return (
      <button
        ref={ref}
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        type="button"
        className={cn(
          'relative inline-flex items-center rounded-full transition-colors duration-200 focus:outline-none focus:ring-2 focus:ring-primary/50 focus:ring-offset-2 focus:ring-offset-background disabled:opacity-50',
          sizeClass,
          checked ? 'bg-primary' : 'bg-border',
          className
        )}
        onClick={() => !disabled && onCheckedChange(!checked)}
        {...props}
      >
        <span
          className={cn(
            'absolute left-0.5 inline-block transform rounded-full bg-white shadow-sm transition-transform duration-200',
            thumbClass,
            checked ? translateClass : 'translate-x-0'
          )}
        />
      </button>
    );
  }
);
Toggle.displayName = 'Toggle';

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {}

export function Input({ className, ...props }: InputProps) {
  return <input className={cn('input-field', className)} {...props} />;
}

export interface TextareaProps extends React.TextareaHTMLAttributes<HTMLTextAreaElement> {}

export function Textarea({ className, ...props }: TextareaProps) {
  return <textarea className={cn('input-field min-h-[100px] resize-y', className)} {...props} />;
}

export function Label({ className, ...props }: React.LabelHTMLAttributes<HTMLLabelElement>) {
  return <label className={cn('label-text', className)} {...props} />;
}