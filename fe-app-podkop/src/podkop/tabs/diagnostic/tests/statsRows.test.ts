import { describe, expect, it } from 'vitest';
import { statsRows } from '../helpers/statsRows';

const stats = {
  running: true,
  at: 1,
  up: 1000000,
  down: 5000000000,
  connections: 42,
  memory: 64000000,
};

describe('statsRows', () => {
  it('has the memory, the connections and the traffic since the start', () => {
    expect(statsRows(stats).map((row) => row.value)).toEqual([
      '64 MB',
      '42',
      'Downlink 5 GB, Uplink 1 MB',
    ]);
  });

  it('has no row while podkop does not run', () => {
    expect(statsRows(undefined)).toEqual([]);
    expect(statsRows({ ...stats, running: false })).toEqual([]);
  });
});
