import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  catchUp,
  isPodkopError,
  missedSome,
  watchLog,
  type LogLine,
} from '../logWatch.service';

function line(id: number, time: number, msg = 'podkop: [info] x'): LogLine {
  return { id, time, msg };
}

describe('catchUp', () => {
  const minute = 60 * 1000;
  const log = [
    line(10, 0),
    line(11, 20 * minute),
    line(12, 25 * minute),
    line(13, 30 * minute),
  ];

  it('gives the lines after the cursor and the newest id', () => {
    expect(catchUp(log, 11)).toEqual({ lines: [log[2], log[3]], cursor: 13 });
    expect(catchUp(log, 13)).toEqual({ lines: [], cursor: 13 });
  });

  it('takes only the last minutes when the tab has seen no line', () => {
    expect(catchUp(log, undefined)).toEqual({
      lines: [log[2], log[3]],
      cursor: 13,
    });
  });

  it('takes a cursor beyond the newest line as one of the last boot', () => {
    expect(catchUp(log, 5000)).toEqual({
      lines: [log[2], log[3]],
      cursor: 13,
    });
  });

  it('keeps the cursor of an empty log', () => {
    expect(catchUp([], 7)).toEqual({ lines: [], cursor: 7 });
  });
});

describe('missedSome', () => {
  const few = [line(50, 0), line(51, 0), line(52, 0)];

  it('asks again when the few lines start after a gap', () => {
    expect(missedSome(few, 40)).toBe(true);
  });

  it('does not when they follow the cursor or nothing came', () => {
    expect(missedSome(few, 49)).toBe(false);
    expect(missedSome(few, 52)).toBe(false);
    expect(missedSome([], 52)).toBe(false);
  });

  it('does not for the first turn or after a reboot', () => {
    expect(missedSome(few, undefined)).toBe(false);
    expect(missedSome(few, 900)).toBe(false);
  });
});

describe('isPodkopError', () => {
  it('tells the errors of the backend', () => {
    expect(isPodkopError(line(1, 0, 'podkop[42]: [error] x'))).toBe(true);
    expect(isPodkopError(line(1, 0, 'podkop: [fatal] x'))).toBe(true);
    expect(isPodkopError(line(1, 0, 'podkop[42]: [ERROR] x'))).toBe(true);
  });

  it('leaves other lines and other programs', () => {
    expect(isPodkopError(line(1, 0, 'podkop[42]: [warn] x'))).toBe(false);
    expect(isPodkopError(line(1, 0, 'uhttpd[7]: [error] podkop'))).toBe(false);
    expect(isPodkopError(line(1, 0, 'podkop-guard: [error] x'))).toBe(false);
  });
});

describe('watchLog', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  // LuCI loads the page again some seconds after an apply was asked: a line taken out of the log before was
  // held in the memory of that page, and gone with it
  it('leaves the lines in the log while an apply is waited for, for this page or the next one', async () => {
    vi.useFakeTimers();
    const kept: Record<string, string> = {};
    vi.stubGlobal('sessionStorage', {
      getItem: (key: string) => kept[key] ?? null,
      setItem: (key: string, value: string) => void (kept[key] = value),
    });
    vi.stubGlobal('document', { hidden: false, addEventListener: () => {} });
    const log = [line(1, 0)];
    let asked = 0;
    let answered = () => {};
    vi.stubGlobal('rpc', {
      declare: () => async () => {
        asked++;
        answered();
        return { log: [...log] };
      },
    });
    let waits = false;
    const seen: number[] = [];
    watchLog(
      ({ id }) => seen.push(id),
      () => waits,
    );
    await vi.advanceTimersByTimeAsync(0);
    expect(seen).toEqual([1]);

    log.push(line(2, 1, 'podkop: [error] x'));
    // the apply is asked while an answer of the log is on its way
    answered = () => (waits = true);
    await vi.advanceTimersByTimeAsync(10000);
    expect(asked).toBe(2);
    await vi.advanceTimersByTimeAsync(20000);
    expect(asked).toBe(2);
    expect(seen).toEqual([1]);
    expect(kept['podkop-log-id']).toBe('1');

    answered = () => {};
    waits = false;
    await vi.advanceTimersByTimeAsync(10000);
    expect(seen).toEqual([1, 2]);
  });
});
