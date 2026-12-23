import { beforeEach, describe, expect, it, vi } from 'vitest';
import { getRules } from '../getRules';

const ask = vi.fn();
const declare = vi.fn(() => ask);
vi.stubGlobal('rpc', { declare });
const command = vi.fn();
vi.mock('../../shell', () => ({
  PodkopShellMethods: { rules: () => command() },
}));

const REPORT = { status: { backend: true, running: true }, rules: [] };
const STOPPED = { status: { backend: false, enabled: 1 } };

describe('getRules', () => {
  beforeEach(() => {
    ask.mockReset();
    command.mockReset().mockResolvedValue({ success: true, data: STOPPED });
  });

  it('asks the running backend, by a request of its own', async () => {
    ask.mockResolvedValue(REPORT);
    expect(await getRules()).toEqual(REPORT);
    expect(await getRules()).toEqual(REPORT);
    expect(command).not.toHaveBeenCalled();
    expect(declare).toHaveBeenCalledExactlyOnceWith({
      object: 'podkop',
      method: 'rules',
      nobatch: true,
    });
  });

  it.each([
    ['no object: the status of ubus', () => ask.mockResolvedValue(4)],
    [
      'a login of before the upgrade: denied',
      () =>
        ask.mockRejectedValue(
          new Error(
            'RPC call to podkop/rules failed with error -32002: Access denied',
          ),
        ),
    ],
  ])(
    'asks the program without an answer of the backend: %s',
    async (_n, set) => {
      set();
      expect(await getRules()).toEqual(STOPPED);
    },
  );

  it('is undefined when the router did not answer, and does not ask it twice', async () => {
    ask.mockRejectedValue(new Error('XHR request timed out'));
    expect(await getRules()).toBeUndefined();
    expect(command).not.toHaveBeenCalled();
  });

  it('is undefined when the program says something else (one of before 0.8.29)', async () => {
    ask.mockResolvedValue(3);
    command.mockResolvedValue({ success: true, data: 'Usage: podkop ...' });
    expect(await getRules()).toBeUndefined();
    command.mockResolvedValue({ success: false, error: 'x' });
    expect(await getRules()).toBeUndefined();
  });
});
