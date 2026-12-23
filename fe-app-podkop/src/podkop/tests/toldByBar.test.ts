import { beforeEach, describe, expect, it, vi } from 'vitest';

// one failure of an apply was told by the bar and by a red notice of the log at once

let told: typeof import('../toldByBar');
const raised: string[] = [];
const raise = (line: string) => told.raiseUntold(line, () => raised.push(line));

beforeEach(async () => {
  vi.resetModules();
  told = await import('../toldByBar');
  raised.length = 0;
});

const LINE = '[error] set up the firewall: x';
const RESULT =
  'sing-box runs the settings, but podkop could not set up the firewall: x; it is tried again by itself';

describe('raiseUntold', () => {
  it('raises an error when the bar tells nothing, or something else', () => {
    raise(LINE);
    told.barTells({ waiting: false, message: 'applied in 50 ms' });
    raise(LINE);
    expect(raised).toEqual([LINE, LINE]);
  });

  it('does not raise what the bar tells, dismissed or not', () => {
    told.barTells({ waiting: false, message: RESULT });
    raise(LINE);
    told.barTells({ waiting: false });
    raise(LINE);
    expect(raised).toEqual([]);
    raise('[error] a check name: y');
    expect(raised).toHaveLength(1);
  });

  it('holds an error back while the bar waits for the result', () => {
    told.barTells({ waiting: true });
    raise(LINE);
    raise('[fatal] another');
    expect(raised).toEqual([]);
    told.barTells({ waiting: false, message: RESULT });
    expect(raised).toEqual(['[fatal] another']);
    // each once
    told.barTells({ waiting: false });
    expect(raised).toHaveLength(1);
  });
});
