import { describe, expect, it, vi } from 'vitest';
import { testServers } from '../helpers/latencyTest';
import type { Podkop } from '../../../types';

const server = (code: string, tested = true) =>
  ({
    code,
    test: tested ? { result: 'answer', age_s: 5, delay: 50 } : undefined,
  }) as Podkop.Outbound;
const rule = (...outbounds: Podkop.Outbound[]) =>
  ({ code: 'main-out', outbounds }) as Podkop.OutboundGroup;
const ok =
  <T>(data: T) =>
  async (_tag: string) =>
    ({ success: true, data }) as Podkop.MethodResponse<T>;
const none = async (_tag: string) => ({ success: false as const, error: '' });

describe('testServers', () => {
  it('has the rule make a round, and leaves its results to the tiles', async () => {
    const calls = { group: vi.fn(ok({ a: 50 })), server: vi.fn(none) };
    // (b is not in the answer: that tells nothing of it)
    expect(await testServers(rule(server('a'), server('b')), calls)).toEqual({
      waits: [],
    });
    expect(calls.group).toHaveBeenCalledWith('main-out');
    expect(calls.server).not.toHaveBeenCalled();
  });

  it('has the only server of a rule tested alone, which tells why there is no result', async () => {
    const test = (data: Podkop.GetClashApiProxyLatency) => {
      const calls = { group: vi.fn(none), server: vi.fn(ok(data)) };
      const done = testServers(rule(server('a')), calls);
      expect(calls.group).not.toHaveBeenCalled();
      expect(calls.server).toHaveBeenCalledWith('a');
      return done;
    };
    expect(await test({ result: 'passed', tag: 'a', delay: 5 })).toEqual({
      waits: [],
    });
    expect(await test({ result: 'not_tested', tag: 'a' })).toEqual({
      problem: 'Not tested: the router has no internet connection now.',
      waits: [],
    });
    const later = await test({ result: 'not_finished', tag: 'a' });
    expect(later.waits).toEqual(['a']);
    expect(later.problem).toContain('The test goes on');
  });

  it('waits for the next round when one was under way', async () => {
    expect(
      await testServers(rule(server('a'), server('b'), server('c', false)), {
        group: ok({}),
        server: ok({ result: 'passed' as const, tag: 'a', delay: 5 }),
      }),
    ).toEqual({ waits: ['a', 'b'] });
  });

  // the answers of the backend to a rule whose servers are all dead and whose fallback is Block: the round
  // names no server, and there is nothing in use to test, whether another round is begun or not
  it('does not blame the network for a rule on Block, or for one without servers', async () => {
    for (const round of [{ round: true }, {}]) {
      expect(
        await testServers(rule(server('a'), server('b')), {
          group: ok({}),
          server: ok({ result: 'not_tested' as const, tag: 'block', ...round }),
        }),
      ).toEqual({ waits: ['a', 'b'] });
    }
    const calls = {
      group: vi.fn(ok({})),
      server: vi.fn(ok({ result: 'not_tested' as const, tag: 'block' })),
    };
    expect(await testServers(rule(server('block', false)), calls)).toEqual({
      waits: [],
    });
    expect(calls.group).not.toHaveBeenCalled();
    expect(calls.server).not.toHaveBeenCalled();
  });

  // (its one key was taken for the delay of a server, and nothing was told)
  it('says so too when the backend made no round for that', async () => {
    const calls = {
      group: ok({
        result: 'not_tested' as const,
        message: 'the router has no internet connection',
      }),
      server: vi.fn(none),
    };
    expect(await testServers(rule(server('a'), server('b')), calls)).toEqual({
      problem: 'Not tested: the router has no internet connection now.',
      waits: [],
    });
    expect(calls.server).not.toHaveBeenCalled();
  });

  it('says that the router is without a network when no round was made for that', async () => {
    const calls = {
      group: ok({}),
      server: vi.fn(ok({ result: 'not_tested' as const, tag: 'a' })),
    };
    expect(await testServers(rule(server('a'), server('b')), calls)).toEqual({
      problem: 'Not tested: the router has no internet connection now.',
      waits: [],
    });
    expect(calls.server).toHaveBeenCalledWith('main-out');
  });

  it('says that the test did not start, and asks nothing for a rule without servers', async () => {
    const calls = { group: vi.fn(none), server: vi.fn(none) };
    const text = 'The test could not be started. Check that podkop runs.';
    expect(await testServers(rule(), calls)).toEqual({ waits: [] });
    expect(calls.group).not.toHaveBeenCalled();
    expect(await testServers(rule(server('a'), server('b')), calls)).toEqual({
      problem: text,
      waits: [],
    });
    expect((await testServers(rule(server('a')), calls)).problem).toBe(text);
  });
});
