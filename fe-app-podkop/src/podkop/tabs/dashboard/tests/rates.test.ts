import { describe, expect, it } from 'vitest';
import { ratesOf } from '../helpers/rates';
import type { Podkop } from '../../../types';

function stats(patch: Partial<Podkop.Stats>): Podkop.Stats {
  return {
    running: true,
    at: 0,
    up: 0,
    down: 0,
    connections: 0,
    memory: 0,
    ...patch,
  };
}

describe('ratesOf', () => {
  it('makes the rates of two answers by the clock of the backend', () => {
    expect(
      ratesOf(
        stats({ at: 3000, up: 3000, down: 9000 }),
        stats({ at: 1000, up: 1000, down: 1000 }),
      ),
    ).toEqual({ up: 1000, down: 4000 });
  });

  it('has none for the first answer or while nothing runs', () => {
    expect(ratesOf(stats({ up: 5 }), undefined)).toBeUndefined();
    expect(ratesOf(undefined, stats({}))).toBeUndefined();
    expect(ratesOf(stats({ running: false }), stats({}))).toBeUndefined();
  });

  it('gives no rate when the counts went down (another sing-box)', () => {
    expect(
      ratesOf(
        stats({ at: 2000, up: 10, down: 10 }),
        stats({ at: 1000, up: 500, down: 500 }),
      ),
    ).toEqual({ up: 0, down: 0 });
  });
});
