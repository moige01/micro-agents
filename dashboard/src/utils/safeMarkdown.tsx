import type { ReactNode } from 'react';

/**
 * Pure-React sanitized Markdown renderer for untrusted Sandbox Artifacts.
 * Never uses `dangerouslySetInnerHTML`, never renders raw HTML tags, and only allows plain
 * text, headings, lists, blockquotes, fenced code blocks, bold/italic/inline-code spans.
 */
export function SafeMarkdown({ content }: { content: string }) {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const blocks: ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Fenced code block
    if (line.trimStart().startsWith('```')) {
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trimStart().startsWith('```')) {
        codeLines.push(lines[i]);
        i += 1;
      }
      i += 1;
      blocks.push(
        <pre
          key={`code-${blocks.length}`}
          className="my-2 overflow-x-auto rounded border border-[#243041] bg-[#0c1117] p-3 font-mono text-xs text-[#e6edf5]"
        >
          <code>{codeLines.join('\n')}</code>
        </pre>,
      );
      continue;
    }

    // Blank line
    if (line.trim() === '') {
      i += 1;
      continue;
    }

    // Headings
    const headingMatch = /^(#{1,4})\s+(.*)$/.exec(line);
    if (headingMatch) {
      const level = headingMatch[1].length;
      const text = renderInline(headingMatch[2]);
      const cls =
        level === 1
          ? 'mt-3 mb-1.5 text-base font-semibold text-[#e6edf5]'
          : level === 2
            ? 'mt-3 mb-1 text-sm font-semibold text-[#e6edf5]'
            : 'mt-2 mb-1 text-xs font-semibold text-[#cbd5e1]';
      blocks.push(
        <div key={`h-${blocks.length}`} className={cls}>
          {text}
        </div>,
      );
      i += 1;
      continue;
    }

    // Unordered list
    if (/^\s*[-*]\s+/.test(line)) {
      const items: ReactNode[] = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        const text = lines[i].replace(/^\s*[-*]\s+/, '');
        items.push(
          <li key={`li-${items.length}`} className="leading-relaxed">
            {renderInline(text)}
          </li>,
        );
        i += 1;
      }
      blocks.push(
        <ul key={`ul-${blocks.length}`} className="my-1.5 list-disc space-y-1 pl-5 text-sm text-[#cbd5e1]">
          {items}
        </ul>,
      );
      continue;
    }

    // Blockquote
    if (line.startsWith('> ')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].startsWith('> ')) {
        quoteLines.push(lines[i].slice(2));
        i += 1;
      }
      blocks.push(
        <blockquote
          key={`bq-${blocks.length}`}
          className="my-2 border-l-2 border-[#38bdf8] pl-3 text-sm text-[#8ea0b5]"
        >
          {renderInline(quoteLines.join(' '))}
        </blockquote>,
      );
      continue;
    }

    // Paragraph (any embedded HTML tags remain escaped as literal React text)
    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() !== '' &&
      !lines[i].trimStart().startsWith('```') &&
      !/^(#{1,4})\s+/.test(lines[i]) &&
      !/^\s*[-*]\s+/.test(lines[i]) &&
      !lines[i].startsWith('> ')
    ) {
      paraLines.push(lines[i]);
      i += 1;
    }
    blocks.push(
      <p key={`p-${blocks.length}`} className="my-1.5 text-sm leading-relaxed text-[#cbd5e1]">
        {renderInline(paraLines.join(' '))}
      </p>,
    );
  }

  return <div className="space-y-1 break-words">{blocks}</div>;
}

function renderInline(text: string): ReactNode[] {
  const parts: ReactNode[] = [];
  // Tokenize inline code (`...`) and strong (**...**) safely without executing HTML.
  const regex = /(`[^`]+`|\*\*[^*]+\*\*)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null = regex.exec(text);

  while (match !== null) {
    if (match.index > lastIndex) {
      parts.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith('`') && token.endsWith('`')) {
      parts.push(
        <code
          key={`ic-${match.index}`}
          className="rounded bg-[#0c1117] px-1 py-0.5 font-mono text-xs text-[#38bdf8]"
        >
          {token.slice(1, -1)}
        </code>,
      );
    } else if (token.startsWith('**') && token.endsWith('**')) {
      parts.push(
        <strong key={`b-${match.index}`} className="font-semibold text-[#e6edf5]">
          {token.slice(2, -2)}
        </strong>,
      );
    }
    lastIndex = match.index + token.length;
    match = regex.exec(text);
  }

  if (lastIndex < text.length) {
    parts.push(text.slice(lastIndex));
  }
  return parts;
}
