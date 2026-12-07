import { Component, StrictMode, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { initTheme } from './theme';
import App from './App';
import './index.css';

// CSP-safe synchronous theme initialization before React mounts (no inline script in index.html).
initTheme();

interface ErrorBoundaryState {
  hasError: boolean;
}

/**
 * Sanitized top-level React ErrorBoundary (Audit B-15).
 * Prevents blank crashes and never exposes secret note state or raw stack traces.
 */
class AppErrorBoundary extends Component<{ children: ReactNode }, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(): void {
    // Intentionally do not log error/component props to console to avoid leaking note state.
  }

  render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-[var(--zc-canvas)] px-4 text-[var(--zc-text)]">
          <div className="w-full max-w-md space-y-3 rounded-[6px] border border-[var(--zc-danger-border)] bg-[var(--zc-card)] p-5 font-mono text-xs shadow-[var(--zc-card-shadow)]">
            <div className="text-sm font-semibold text-[var(--zc-danger-text)]">
              ZeroCurve UI encountered an unexpected error
            </div>
            <p className="leading-relaxed text-[var(--zc-muted)]">
              Your funds and offline secret notes are unaffected. Reload to recover cleanly.
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="zc-btn-primary h-9 rounded-[4px] px-4 font-semibold uppercase tracking-wider"
            >
              Reload App
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

const rootEl = document.getElementById('root');
if (!rootEl) {
  throw new Error('ZeroCurve root element not found');
}

createRoot(rootEl).render(
  <StrictMode>
    <AppErrorBoundary>
      <App />
    </AppErrorBoundary>
  </StrictMode>,
);
