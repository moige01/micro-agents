import { useState, type FormEvent } from 'react';
import { api, ApiClientError } from '../api/client';
import type { SessionInfo } from '../types/api';

interface AuthGateProps {
  onAuthenticated: (session: SessionInfo) => void;
}

/**
 * Zero-trust cookie sign-in gate.
 * Exchanges an operator bearer token via `POST /api/v1/auth/session` for a signed
 * `HttpOnly; SameSite=Strict` cookie. Never persists tokens in `localStorage` or `sessionStorage`.
 */
export function AuthGate({ onAuthenticated }: AuthGateProps) {
  const [token, setToken] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(ev: FormEvent) {
    ev.preventDefault();
    const trimmed = token.trim();
    if (!trimmed) {
      setError('Enter an operator bearer token to start a session.');
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const session = await api.createSession(trimmed);
      setToken('');
      onAuthenticated(session);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setError(err.message);
      } else {
        setError('Unable to reach the Micro Agents Runtime API.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#0c1117] px-4 py-12">
      <div className="w-full max-w-md border border-[#243041] bg-[#131a24] p-7">
        <div className="mb-6 flex items-center gap-3 border-b border-[#243041] pb-5">
          <div className="flex h-9 w-9 items-center justify-center border border-[#38bdf8]/40 bg-[#0c1117] font-mono text-sm font-bold text-[#38bdf8]">
            MA
          </div>
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-[#e6edf5]">
              Micro Agents Runtime
            </h1>
            <p className="text-xs text-[#8ea0b5]">
              Single-host zero-trust MicroVM operator console
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="operator-token"
              className="mb-1.5 block text-sm font-medium text-[#e6edf5]"
            >
              Operator bearer token
            </label>
            <input
              id="operator-token"
              name="token"
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="Paste scoped operator token"
              disabled={submitting}
              className="w-full border border-[#243041] bg-[#0c1117] px-3 py-2 font-mono text-sm text-[#e6edf5] placeholder:text-[#5c6f85] focus:border-[#38bdf8] focus:outline-none"
            />
          </div>

          {error && (
            <div
              role="alert"
              className="border border-[#f87171]/40 bg-[#f87171]/10 px-3 py-2 text-sm text-[#f87171]"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full cursor-pointer border border-[#38bdf8]/60 bg-[#38bdf8]/15 px-4 py-2 text-sm font-semibold text-[#e6edf5] transition-colors hover:bg-[#38bdf8]/25 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {submitting ? 'Establishing session…' : 'Sign in'}
          </button>
        </form>

        <div className="mt-6 border-t border-[#243041] pt-4 text-xs leading-relaxed text-[#8ea0b5]">
          Tokens are exchanged once over <code className="text-[#cbd5e1]">POST /api/v1/auth/session</code>{' '}
          for a signed <code className="text-[#cbd5e1]">HttpOnly; SameSite=Strict</code> cookie.
          No credentials are stored in browser storage, and raw Secrets are never accessible over HTTP.
        </div>
      </div>
    </div>
  );
}
