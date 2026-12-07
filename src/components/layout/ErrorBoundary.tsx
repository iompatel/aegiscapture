import { Component, type ErrorInfo, type ReactNode } from 'react';

interface State {
  error: Error | null;
}

/**
 * Last-resort guard so a render error shows a recovery screen instead of a
 * blank window. Captured data lives in SQLite, so reloading is always safe.
 */
export class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('Unhandled UI error', error, info.componentStack);
  }

  render() {
    if (!this.state.error) return this.props.children;

    return (
      <div className="min-h-screen flex items-center justify-center bg-surface p-6">
        <div className="glass-card max-w-lg w-full p-6 space-y-4">
          <h1 className="text-xl font-semibold text-text-primary">Something went wrong</h1>
          <p className="text-sm text-text-secondary">
            The interface hit an unexpected error. Your captured data is stored locally and is not affected.
          </p>
          <pre className="text-xs text-critical bg-surface-elevated rounded-lg p-3 overflow-auto max-h-40">
            {this.state.error.message}
          </pre>
          <button
            onClick={() => window.location.reload()}
            className="px-4 py-2 rounded-lg bg-primary text-white text-sm font-medium"
          >
            Reload application
          </button>
        </div>
      </div>
    );
  }
}
