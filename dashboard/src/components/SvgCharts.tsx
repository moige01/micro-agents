import type { QuantilePoint } from '../types/api';

/**
 * Additively merges fixed-bucket histograms across multiple `QuantilePoint` buckets and computes
 * Prometheus linear-interpolated quantile `q` (`0.0..=1.0`). Never averages percentiles.
 */
export function mergeQuantilePoints(
  points: QuantilePoint[],
  q: number,
): number | null {
  const valid = points.filter(
    (p) => p.histogram && p.histogram.bounds.length > 0 && p.histogram.total_count > 0,
  );
  if (valid.length === 0) return null;

  const bounds = valid[0].histogram.bounds;
  const counts = new Array<number>(bounds.length + 1).fill(0);
  let totalCount = 0;

  for (const pt of valid) {
    if (pt.histogram.bounds.length !== bounds.length) continue;
    for (let i = 0; i < counts.length; i += 1) {
      counts[i] += pt.histogram.counts[i] ?? 0;
    }
    totalCount += pt.histogram.total_count;
  }

  if (totalCount === 0) return null;
  const clampedQ = Math.min(1, Math.max(0, q));
  const rank = clampedQ * totalCount;

  let cumulative = 0;
  let lowerBound = 0;
  for (let i = 0; i < bounds.length; i += 1) {
    const upperBound = bounds[i];
    const bucketCount = counts[i] ?? 0;
    const prevCum = cumulative;
    cumulative += bucketCount;
    if (cumulative >= rank) {
      if (bucketCount === 0) return upperBound;
      const frac = Math.min(1, Math.max(0, (rank - prevCum) / bucketCount));
      return lowerBound + (upperBound - lowerBound) * frac;
    }
    lowerBound = upperBound;
  }
  return bounds[bounds.length - 1] ?? null;
}

export interface LineSeriesSpec {
  id: string;
  label: string;
  color: string;
  values: Array<number | null>;
}

interface MultiLineSvgChartProps {
  testId: string;
  ariaLabel: string;
  timestamps: string[];
  series: LineSeriesSpec[];
  formatY: (val: number) => string;
  emptyMessage?: string;
}

function formatAxisTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(11, 16);
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(d.getUTCDate()).padStart(2, '0');
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const min = String(d.getUTCMinutes()).padStart(2, '0');
  return `${mm}-${dd} ${hh}:${min}`;
}

export function MultiLineSvgChart({
  testId,
  ariaLabel,
  timestamps,
  series,
  formatY,
  emptyMessage = 'No rollup samples recorded in the selected window.',
}: MultiLineSvgChartProps) {
  const width = 720;
  const height = 220;
  const padLeft = 64;
  const padRight = 18;
  const padTop = 16;
  const padBottom = 34;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const numericValues: number[] = [];
  for (const s of series) {
    for (const v of s.values) {
      if (v !== null && Number.isFinite(v)) numericValues.push(v);
    }
  }

  const maxVal = numericValues.length > 0 ? Math.max(...numericValues, 0.001) : 1;
  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((frac) => maxVal * frac);

  const xForIndex = (idx: number) => {
    if (timestamps.length <= 1) return padLeft + plotW / 2;
    return padLeft + (idx / (timestamps.length - 1)) * plotW;
  };

  const yForValue = (val: number) => padTop + plotH - (Math.max(0, val) / maxVal) * plotH;

  const xTickIndices =
    timestamps.length <= 1
      ? timestamps.map((_, i) => i)
      : Array.from(new Set([0, Math.floor((timestamps.length - 1) / 2), timestamps.length - 1]));

  return (
    <svg
      data-testid={testId}
      role="img"
      aria-label={ariaLabel}
      viewBox={`0 0 ${width} ${height}`}
      className="h-56 w-full select-none bg-[#0c1117]"
    >
      <title>{ariaLabel}</title>

      {/* Horizontal gridlines + Y labels */}
      {yTicks.map((tick, i) => {
        const y = yForValue(tick);
        return (
          <g key={i}>
            <line
              x1={padLeft}
              y1={y}
              x2={width - padRight}
              y2={y}
              stroke="#243041"
              strokeWidth="1"
              strokeDasharray={i === 0 ? undefined : '2 3'}
            />
            <text
              x={padLeft - 8}
              y={y + 4}
              textAnchor="end"
              fill="#8ea0b5"
              fontSize="10"
              fontFamily="ui-monospace, monospace"
            >
              {formatY(tick)}
            </text>
          </g>
        );
      })}

      {/* X axis tick labels */}
      {xTickIndices.map((idx) => (
        <text
          key={idx}
          x={xForIndex(idx)}
          y={height - 10}
          textAnchor={idx === 0 ? 'start' : idx === timestamps.length - 1 ? 'end' : 'middle'}
          fill="#8ea0b5"
          fontSize="10"
          fontFamily="ui-monospace, monospace"
        >
          {formatAxisTime(timestamps[idx])}
        </text>
      ))}

      {numericValues.length === 0 ? (
        <text
          x={padLeft + plotW / 2}
          y={padTop + plotH / 2}
          textAnchor="middle"
          fill="#6f8299"
          fontSize="12"
          fontFamily="ui-monospace, monospace"
        >
          {emptyMessage}
        </text>
      ) : (
        series.map((s) => {
          const coords: Array<{ x: number; y: number; v: number }> = [];
          s.values.forEach((v, idx) => {
            if (v !== null && Number.isFinite(v)) {
              coords.push({ x: xForIndex(idx), y: yForValue(v), v });
            }
          });
          const pathD = coords
            .map((pt, idx) => `${idx === 0 ? 'M' : 'L'} ${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`)
            .join(' ');
          return (
            <g key={s.id}>
              {coords.length >= 2 && (
                <path
                  d={pathD}
                  fill="none"
                  stroke={s.color}
                  strokeWidth="2"
                  strokeLinejoin="round"
                  strokeLinecap="round"
                />
              )}
              {coords.map((pt, idx) => (
                <circle
                  key={idx}
                  cx={pt.x}
                  cy={pt.y}
                  r="3"
                  fill={s.color}
                  stroke="#0c1117"
                  strokeWidth="1"
                >
                  <title>{`${s.label}: ${formatY(pt.v)}`}</title>
                </circle>
              ))}
            </g>
          );
        })
      )}
    </svg>
  );
}

export interface StackedBarSegment {
  key: string;
  label: string;
  color: string;
  value: number;
}

export interface StackedBarBucket {
  timestamp: string;
  segments: StackedBarSegment[];
  overlayValue?: number;
}

interface StackedBarSvgChartProps {
  testId: string;
  ariaLabel: string;
  buckets: StackedBarBucket[];
  formatY: (val: number) => string;
  overlayLabel?: string;
  overlayColor?: string;
  formatOverlay?: (val: number) => string;
  emptyMessage?: string;
}

export function StackedBarSvgChart({
  testId,
  ariaLabel,
  buckets,
  formatY,
  overlayLabel,
  overlayColor = '#f59e0b',
  formatOverlay,
  emptyMessage = 'No rollup samples recorded in the selected window.',
}: StackedBarSvgChartProps) {
  const width = 720;
  const height = 210;
  const padLeft = 64;
  const padRight = overlayLabel ? 60 : 18;
  const padTop = 16;
  const padBottom = 34;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const totals = buckets.map((b) => b.segments.reduce((acc, s) => acc + Math.max(0, s.value), 0));
  const hasAny = totals.some((t) => t > 0);
  const maxBar = Math.max(...totals, 1);

  const overlayVals = buckets.map((b) => b.overlayValue ?? 0);
  const maxOverlay = Math.max(...overlayVals, 0.01);

  const yTicks = [0, 0.5, 1].map((f) => maxBar * f);
  const slotW = buckets.length > 0 ? plotW / buckets.length : plotW;
  const barW = Math.max(6, Math.min(36, slotW * 0.65));

  const yForBar = (val: number) => padTop + plotH - (Math.max(0, val) / maxBar) * plotH;
  const yForOverlay = (val: number) => padTop + plotH - (Math.max(0, val) / maxOverlay) * plotH;

  const xTickIndices =
    buckets.length <= 1
      ? buckets.map((_, i) => i)
      : Array.from(new Set([0, Math.floor((buckets.length - 1) / 2), buckets.length - 1]));

  return (
    <svg
      data-testid={testId}
      role="img"
      aria-label={ariaLabel}
      viewBox={`0 0 ${width} ${height}`}
      className="h-52 w-full select-none bg-[#0c1117]"
    >
      <title>{ariaLabel}</title>

      {yTicks.map((tick, i) => {
        const y = yForBar(tick);
        return (
          <g key={i}>
            <line
              x1={padLeft}
              y1={y}
              x2={width - padRight}
              y2={y}
              stroke="#243041"
              strokeWidth="1"
              strokeDasharray={i === 0 ? undefined : '2 3'}
            />
            <text
              x={padLeft - 8}
              y={y + 4}
              textAnchor="end"
              fill="#8ea0b5"
              fontSize="10"
              fontFamily="ui-monospace, monospace"
            >
              {formatY(tick)}
            </text>
            {overlayLabel && formatOverlay && (
              <text
                x={width - padRight + 8}
                y={y + 4}
                textAnchor="start"
                fill={overlayColor}
                fontSize="10"
                fontFamily="ui-monospace, monospace"
              >
                {formatOverlay(maxOverlay * (i === 0 ? 0 : i === 1 ? 0.5 : 1))}
              </text>
            )}
          </g>
        );
      })}

      {xTickIndices.map((idx) => (
        <text
          key={idx}
          x={padLeft + idx * slotW + slotW / 2}
          y={height - 10}
          textAnchor="middle"
          fill="#8ea0b5"
          fontSize="10"
          fontFamily="ui-monospace, monospace"
        >
          {formatAxisTime(buckets[idx].timestamp)}
        </text>
      ))}

      {!hasAny ? (
        <text
          x={padLeft + plotW / 2}
          y={padTop + plotH / 2}
          textAnchor="middle"
          fill="#6f8299"
          fontSize="12"
          fontFamily="ui-monospace, monospace"
        >
          {emptyMessage}
        </text>
      ) : (
        <>
          {buckets.map((bucket, bIdx) => {
            const x = padLeft + bIdx * slotW + (slotW - barW) / 2;
            let runningVal = 0;
            return (
              <g key={bucket.timestamp}>
                {bucket.segments.map((seg) => {
                  if (seg.value <= 0) return null;
                  const yBottom = yForBar(runningVal);
                  runningVal += seg.value;
                  const yTop = yForBar(runningVal);
                  const segH = Math.max(1, yBottom - yTop);
                  return (
                    <rect
                      key={seg.key}
                      x={x}
                      y={yTop}
                      width={barW}
                      height={segH}
                      fill={seg.color}
                    >
                      <title>{`${seg.label}: ${formatY(seg.value)}`}</title>
                    </rect>
                  );
                })}
              </g>
            );
          })}

          {overlayLabel && buckets.length > 0 && (
            <g>
              {buckets.length >= 2 && (
                <path
                  d={buckets
                    .map((b, i) => {
                      const cx = padLeft + i * slotW + slotW / 2;
                      const cy = yForOverlay(b.overlayValue ?? 0);
                      return `${i === 0 ? 'M' : 'L'} ${cx.toFixed(1)} ${cy.toFixed(1)}`;
                    })
                    .join(' ')}
                  fill="none"
                  stroke={overlayColor}
                  strokeWidth="2"
                />
              )}
              {buckets.map((b, i) => {
                const cx = padLeft + i * slotW + slotW / 2;
                const cy = yForOverlay(b.overlayValue ?? 0);
                return (
                  <circle key={b.timestamp} cx={cx} cy={cy} r="3" fill={overlayColor}>
                    <title>
                      {`${overlayLabel}: ${formatOverlay ? formatOverlay(b.overlayValue ?? 0) : String(b.overlayValue ?? 0)}`}
                    </title>
                  </circle>
                );
              })}
            </g>
          )}
        </>
      )}
    </svg>
  );
}
