import { afterEach, describe, expect, it, vi } from 'vitest';
import { keepOpenRules, readOpenRules } from '../helpers/openRules';

describe('the unfolded rules of a browser', () => {
  afterEach(() => vi.unstubAllGlobals());

  function storage(first: Record<string, string> = {}) {
    const kept = { ...first };
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => kept[key] ?? null,
      setItem: (key: string, value: string) => (kept[key] = value),
    });
    return kept;
  }

  it('every rule begins folded, and what was unfolded stays so', () => {
    storage();
    expect(readOpenRules()).toEqual([]);
    keepOpenRules(['a', 'b']);
    expect(readOpenRules()).toEqual(['a', 'b']);
  });

  it('takes no harm from what others kept there, nor from a browser that keeps nothing', () => {
    storage({ 'podkop-dashboard-open': '{"a":1}' });
    expect(readOpenRules()).toEqual([]);
    storage({ 'podkop-dashboard-open': 'x' });
    expect(readOpenRules()).toEqual([]);
    vi.stubGlobal('localStorage', {
      getItem: () => {
        throw new Error('no storage');
      },
      setItem: () => {
        throw new Error('full');
      },
    });
    expect(readOpenRules()).toEqual([]);
    expect(() => keepOpenRules(['a'])).not.toThrow();
  });
});
