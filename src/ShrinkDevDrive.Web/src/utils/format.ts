export const GIB = 1024 ** 3;
export const MIB = 1024 ** 2;
export const DEV_DRIVE_MIN_BYTES = 50 * GIB;

export interface ParsedSizeResult {
  bytes: number;
  isDecimalUnit: boolean;
  unit: string;
}

const SIZE_REGEX = /^\s*(\d+(?:\.\d+)?)\s*([a-zA-Z]*)\s*$/;

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) {
    return 'N/A';
  }
  const sign = bytes < 0 ? '-' : '';
  let abs = Math.abs(bytes);
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let idx = 0;
  while (abs >= 1024 && idx < units.length - 1) {
    abs /= 1024;
    idx++;
  }
  return `${sign}${abs.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}

export function parseSizeInput(raw: string): ParsedSizeResult | null {
  const match = SIZE_REGEX.exec(raw);
  if (!match) return null;

  const value = Number(match[1]);
  if (!Number.isFinite(value) || value <= 0) return null;

  const unitUpper = match[2].toUpperCase();
  const table: Record<string, { mul: number; decimal: boolean; label: string }> = {
    '': { mul: 1, decimal: false, label: 'B' },
    B: { mul: 1, decimal: false, label: 'B' },
    K: { mul: 1024, decimal: false, label: 'KiB' },
    KIB: { mul: 1024, decimal: false, label: 'KiB' },
    M: { mul: 1024 ** 2, decimal: false, label: 'MiB' },
    MIB: { mul: 1024 ** 2, decimal: false, label: 'MiB' },
    G: { mul: 1024 ** 3, decimal: false, label: 'GiB' },
    GIB: { mul: 1024 ** 3, decimal: false, label: 'GiB' },
    T: { mul: 1024 ** 4, decimal: false, label: 'TiB' },
    TIB: { mul: 1024 ** 4, decimal: false, label: 'TiB' },
    KB: { mul: 1000, decimal: true, label: 'KB' },
    MB: { mul: 1000 ** 2, decimal: true, label: 'MB' },
    GB: { mul: 1000 ** 3, decimal: true, label: 'GB' },
    TB: { mul: 1000 ** 4, decimal: true, label: 'TB' },
  };

  const entry = table[unitUpper];
  if (!entry) return null;

  return {
    bytes: Math.round(value * entry.mul),
    isDecimalUnit: entry.decimal,
    unit: entry.label,
  };
}

export function bytesToGiB(bytes: number): number {
  return Math.round((bytes / GIB) * 100) / 100;
}

export function clampPercent(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, value));
}
