import { beforeEach, describe, expect, it, vi } from 'vitest';

// one failure of an apply was told by the bar and by a red notice of the log at once

let told: typeof import('../toldByBar');

beforeEach(async () => {
  vi.resetModules();
  told = await import('../toldByBar');
});

const LINE = '[error] set up the firewall: x';
const RESULT =
  'sing-box runs the settings, but podkop could not set up the firewall: x; it is tried again by itself';

describe('toldByBar', () => {
  it('is no error when the bar tells nothing, or something else', () => {
    expect(told.toldByBar(LINE)).toBe(false);
    told.barTells({ waiting: false, message: 'applied in 50 ms' });
    expect(told.toldByBar(LINE)).toBe(false);
  });

  it('is what the bar tells, dismissed or not', () => {
    told.barTells({ waiting: false, message: RESULT });
    expect(told.toldByBar(LINE)).toBe(true);
    told.barTells({ waiting: false });
    expect(told.toldByBar(LINE)).toBe(true);
    expect(told.toldByBar('[error] a check name: y')).toBe(false);
  });

  it('knows while the bar waits for a result', () => {
    expect(told.barWaits()).toBe(false);
    told.barTells({ waiting: true });
    expect(told.barWaits()).toBe(true);
    told.barTells({ waiting: false, message: RESULT });
    expect(told.barWaits()).toBe(false);
  });
});
