import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createPressGuard, PRESS_GUARD_MS } from '../helpers/pressGuard';

let clock = 0;
const press = vi.fn();
const at = (timeStamp: number) => ({ timeStamp }) as Event;

describe('createPressGuard', () => {
  beforeEach(() => {
    clock = 1000;
    press.mockClear();
    vi.stubGlobal('performance', { now: () => clock });
  });
  afterEach(() => vi.unstubAllGlobals());

  it('lets a press through that comes 500 ms after the change, and hands it on', () => {
    const guard = createPressGuard();
    const handler = guard.guard(press);
    handler(at(1000));
    expect(press).toHaveBeenCalledTimes(1);
    guard.arm();
    clock = 1000 + PRESS_GUARD_MS;
    handler(at(clock));
    expect(press).toHaveBeenCalledTimes(2);
    expect(press).toHaveBeenLastCalledWith(at(clock));
  });

  it('goes by the time of the finger, not by when the page came to it', () => {
    const guard = createPressGuard();
    guard.arm();
    clock = 1600;
    guard.guard(press)(at(1490));
    expect(press).not.toHaveBeenCalled();
  });

  it('goes by its own clock where the events have another one', () => {
    const guard = createPressGuard();
    guard.arm();
    clock = 1100;
    guard.guard(press)(at(1.8e12));
    expect(press).not.toHaveBeenCalled();
    clock = 1600;
    guard.guard(press)(at(1.8e12));
    expect(press).toHaveBeenCalledTimes(1);
  });

  it('goes by its own clock where an event has no time: the buttons would do nothing for good', () => {
    const guard = createPressGuard();
    for (const timeStamp of [0, -5000]) {
      press.mockClear();
      guard.arm();
      clock += PRESS_GUARD_MS - 1;
      guard.guard(press)(at(timeStamp));
      expect(press).not.toHaveBeenCalled();
      clock += 1;
      guard.guard(press)(at(timeStamp));
      expect(press).toHaveBeenCalledTimes(1);
    }
  });
});
