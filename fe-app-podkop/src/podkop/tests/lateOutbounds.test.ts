import { describe, expect, it } from 'vitest';
import {
  fillInLateOutbounds,
  fillLateOutbounds,
  lateCheckId,
} from '../tabs/diagnostic/lateOutbounds';
import { Podkop } from '../types';

const waitingMain =
  '⏳ Main (urltest): not tested in time, its test goes on in the background';
const waitingDirect =
  '⏳ direct (without a proxy): not tested in time, its test goes on in the background';
const summary =
  '⏳ 1 of 2 not tested in time: their tests go on in the background (podkop outbound_check_state 0123456789ab)';
const report = [
  '🌍 Outbounds',
  waitingMain,
  '✅ direct (without a proxy): 45 ms',
  summary,
  '🎯 Server choice',
].join('\n');

function check(
  done: boolean,
  line: string,
  extra: Partial<Podkop.OutboundCheck> = {},
): Podkop.OutboundCheck {
  return {
    id: '0123456789ab',
    left_ms: done ? 20000 : 25000,
    planned: true,
    done,
    pending: done ? 0 : 1,
    items: [
      { waiting: waitingMain, line },
      { waiting: waitingDirect, line: '✅ direct (without a proxy): 45 ms' },
    ],
    ...extra,
  };
}

describe('the outbounds a global check tested after its report', () => {
  it('finds the job the report names', () => {
    expect(lateCheckId(report)).toBe('0123456789ab');
    expect(lateCheckId('✅ Main: 120 ms')).toBeUndefined();
  });

  it('puts each line in the place of the one that waited, and tells the job done', () => {
    expect(fillLateOutbounds(report, check(false, waitingMain))).toBe(report);
    expect(
      fillLateOutbounds(report, check(true, '✅ Main (urltest): s-a 140 ms')),
    ).toBe(
      [
        '🌍 Outbounds',
        '✅ Main (urltest): s-a 140 ms',
        '✅ direct (without a proxy): 45 ms',
        'ℹ️ 1 of 2 tested after the report, in the background',
        '🎯 Server choice',
      ].join('\n'),
    );
  });

  it('puts the lines of the job in the place of a report that came before the Clash API answered', () => {
    const early =
      '🌍 Outbounds\n⏳ The outbounds were not tested in time: the Clash API of podkop has not told them yet; their tests go on in the background (podkop outbound_check_state 0123456789ab)\n🎯 Server choice';
    const waiting = check(false, waitingMain, {
      lines: [waitingMain, '✅ direct (without a proxy): 45 ms'],
    });
    const text = fillLateOutbounds(early, waiting);
    expect(text).toBe(
      `🌍 Outbounds\n${waitingMain}\n✅ direct (without a proxy): 45 ms\n⏳ 1 of 2 not tested in time: their tests go on in the background (podkop outbound_check_state 0123456789ab)\n🎯 Server choice`,
    );
    expect(
      fillLateOutbounds(text, check(true, '✅ Main (urltest): s-a 140 ms')),
    ).toBe(
      '🌍 Outbounds\n✅ Main (urltest): s-a 140 ms\n✅ direct (without a proxy): 45 ms\nℹ️ 1 of 2 tested after the report, in the background\n🎯 Server choice',
    );
  });

  it('asks the job until it is done and shows each answer', async () => {
    const code = { textContent: report } as unknown as Element;
    const answers = [
      check(false, waitingMain),
      check(true, '✅ Main (urltest): s-a 140 ms'),
    ];
    const asked: string[] = [];
    const text = await fillInLateOutbounds(
      code,
      report,
      '0123456789ab',
      async (id) => {
        asked.push(id);
        return { success: true, data: answers.shift()! };
      },
      async () => {},
      () => true,
    );
    expect(asked).toEqual(['0123456789ab', '0123456789ab']);
    expect(code.textContent).toBe(text);
    expect(text).toContain('✅ Main (urltest): s-a 140 ms');
  });

  it('stops when the modal is closed or the backend no longer knows the job', async () => {
    const code = { textContent: report } as unknown as Element;
    let asked = 0;
    const ask = async (): Promise<
      Podkop.MethodResponse<Podkop.OutboundCheck>
    > => {
      asked++;
      return { success: false, error: 'no such check' };
    };
    expect(
      await fillInLateOutbounds(
        code,
        report,
        'x',
        ask,
        async () => {},
        () => true,
      ),
    ).toBe(report);
    expect(asked).toBe(1);
    expect(
      await fillInLateOutbounds(
        code,
        report,
        'x',
        ask,
        async () => {},
        () => false,
      ),
    ).toBe(report);
    expect(asked).toBe(1);
  });
});
