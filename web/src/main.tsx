import { Component, StrictMode, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App';
import './index.css';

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
        <div className="flex min-h-screen items-center justify-center bg-[#0a0c10] px-4 text-[#e6edf3]">
          <div className="w-full max-w-md space-y-3 rounded-[3px] border border-[#993942]/50 bg-[#101318] p-5 font-mono text-xs">
            <div className="text-sm font-semibold text-[#e06c75]">
              ZeroCurve UI encountered an unexpected error
            </div>
            <p className="leading-relaxed text-[#8b949e]">
              Your funds and offline secret notes are unaffected. Reload to recover cleanly.
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="h-9 rounded-[3px] bg-[#3b82f6] px-4 font-semibold uppercase tracking-wider text-white transition hover:bg-[#2563eb]"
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
