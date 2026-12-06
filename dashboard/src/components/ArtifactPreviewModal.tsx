import { useEffect, useState } from 'react';
import { api, ApiClientError, MAX_SAFE_PREVIEW_BYTES } from '../api/client';
import type { ArtifactRecord } from '../types/api';
import { classifyArtifactPreview, formatBytes } from '../utils/format';
import { SafeMarkdown } from '../utils/safeMarkdown';

interface ArtifactPreviewModalProps {
  artifact: ArtifactRecord;
  onClose: () => void;
}

export function ArtifactPreviewModal({ artifact, onClose }: ArtifactPreviewModalProps) {
  const [content, setContent] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const kind = classifyArtifactPreview(artifact);
  const exceedsCap = artifact.size_bytes > MAX_SAFE_PREVIEW_BYTES;

  useEffect(() => {
    if (exceedsCap || kind === 'blocked_html' || kind === 'unsupported') {
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);
    setContent(null);

    api
      .getArtifactPreview(artifact.id)
      .then((res) => {
        if (cancelled) return;
        setContent(res.text);
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof ApiClientError) {
          setError(err.message);
        } else {
          setError('Failed to load artifact preview.');
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [artifact.id, exceedsCap, kind]);

  function renderPreviewBody() {
    if (exceedsCap) {
      return (
        <div
          role="alert"
          className="border border-[#f59e0b]/40 bg-[#f59e0b]/10 p-4 text-sm text-[#f59e0b]"
        >
          Inline preview is limited to 1 MiB ({formatBytes(MAX_SAFE_PREVIEW_BYTES)}). This artifact is{' '}
          <span className="font-mono font-semibold">{formatBytes(artifact.size_bytes)}</span>. Use the
          hardened download link to inspect it locally.
        </div>
      );
    }

    if (kind === 'blocked_html') {
      return (
        <div
          role="alert"
          className="border border-[#f87171]/40 bg-[#f87171]/10 p-4 text-sm text-[#f87171]"
        >
          Raw HTML and SVG artifacts are never rendered inline for zero-trust security. Download this
          artifact as an attachment to inspect it safely offline.
        </div>
      );
    }

    if (kind === 'unsupported') {
      return (
        <div className="border border-[#243041] bg-[#0c1117] p-4 text-sm text-[#8ea0b5]">
          Binary or unsupported media type (<code className="text-[#cbd5e1]">{artifact.content_type}</code>).
          Download the artifact as an attachment to inspect it.
        </div>
      );
    }

    if (loading) {
      return <div className="p-4 font-mono text-xs text-[#8ea0b5]">Loading safe preview…</div>;
    }

    if (error) {
      return (
        <div
          role="alert"
          className="border border-[#f87171]/40 bg-[#f87171]/10 p-4 text-sm text-[#f87171]"
        >
          {error}
        </div>
      );
    }

    if (content === null) {
      return null;
    }

    if (kind === 'markdown') {
      return (
        <div
          className="max-h-[65vh] overflow-auto border border-[#243041] bg-[#131a24] p-4"
          data-testid="artifact-markdown-preview"
        >
          <SafeMarkdown content={content} />
        </div>
      );
    }

    if (kind === 'json') {
      let formatted = content;
      try {
        formatted = JSON.stringify(JSON.parse(content), null, 2);
      } catch {
        // Keep raw JSONL/unparsed text verbatim
      }
      return (
        <pre
          className="max-h-[65vh] overflow-auto border border-[#243041] bg-[#0c1117] p-4 font-mono text-xs leading-relaxed text-[#e6edf5]"
          data-testid="artifact-json-preview"
        >
          {formatted}
        </pre>
      );
    }

    return (
      <pre
        className="max-h-[65vh] overflow-auto border border-[#243041] bg-[#0c1117] p-4 font-mono text-xs leading-relaxed text-[#e6edf5]"
        data-testid="artifact-text-preview"
      >
        {content}
      </pre>
    );
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Artifact preview: ${artifact.path}`}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
    >
      <div className="flex w-full max-w-4xl flex-col border border-[#243041] bg-[#131a24]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#243041] px-4 py-3">
          <div className="min-w-0">
            <h2 className="truncate font-mono text-sm font-semibold text-[#e6edf5]">
              {artifact.path}
            </h2>
            <p className="mt-0.5 font-mono text-xs text-[#8ea0b5]">
              {artifact.content_type} • {formatBytes(artifact.size_bytes)} • sha256:
              {artifact.sha256.slice(0, 12)}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <a
              href={api.artifactDownloadUrl(artifact.id)}
              download
              className="border border-[#38bdf8]/60 bg-[#38bdf8]/15 px-3 py-1.5 text-xs font-medium text-[#e6edf5] hover:bg-[#38bdf8]/25"
            >
              Download attachment
            </a>
            <button
              type="button"
              onClick={onClose}
              className="cursor-pointer border border-[#243041] bg-[#192230] px-3 py-1.5 text-xs font-medium text-[#cbd5e1] hover:text-white"
            >
              Close
            </button>
          </div>
        </div>
        <div className="p-4">{renderPreviewBody()}</div>
      </div>
    </div>
  );
}
