import { describe, expect, it } from 'vitest';
import {
  oldTest,
  testAfterCheck,
  testedSince,
  testProblem,
} from '../helpers/testAge';
import { hasNewTest } from '../helpers/detectWidget';
import type { IDetectWidget } from '../../../services';
import type { Podkop } from '../../../types';

const test = (change: Partial<Podkop.ServerTest>) => ({
  test: { result: 'old', age_s: 960, ...change } as Podkop.ServerTest,
});

describe('oldTest', () => {
  it('is of a result the backend calls old, and of no other, whatever its age', () => {
    expect(oldTest({}, 0, 0)).toBeUndefined();
    // a large rule in use is tested in turns: 281 s were measured
    expect(
      oldTest(test({ result: 'answer', age_s: 281, delay: 50 }), 0, 0),
    ).toBeUndefined();
    expect(
      oldTest(test({ result: 'silent', age_s: 9000 }), 0, 0),
    ).toBeUndefined();
  });

  it('says of which test the number is, and counts its age on', () => {
    expect(oldTest(test({ delay: 50 }), 0, 0)).toEqual({
      ago: '16 min ago',
      text: 'This number is from the last test, 16 min ago. “Test latency” tests the server now.',
    });
    expect(oldTest(test({ delay: 50 }), 1000, 61000)!.ago).toBe('17 min ago');
    expect(oldTest(test({ delay: 50, age_s: 3599 }), 0, 0)!.ago).toBe(
      '59 min ago',
    );
    expect(oldTest(test({ delay: 50, age_s: 3600 }), 0, 0)!.ago).toBe(
      '1 h ago',
    );
    // (with a check interval of 10 s a result is old after 25 s)
    expect(oldTest(test({ delay: 50, age_s: 25 }), 0, 0)!.ago).toBe(
      '1 min ago',
    );
  });

  it('says of a failed one that the server did not answer it', () => {
    expect(oldTest(test({}), 0, 0)!.text).toBe(
      'The server did not answer the last test, 16 min ago. “Test latency” tests it now.',
    );
  });
});

describe('testedSince', () => {
  it('tells a test that ended after the press', () => {
    // pressed at 10 s, read at 20 s
    expect(testedSince(test({ age_s: 9 }), 20000, 10000)).toBe(true);
    expect(testedSince(test({ age_s: 10 }), 20000, 10000)).toBe(false);
    expect(testedSince({}, 20000, 10000)).toBe(false);
  });
});

describe('testProblem', () => {
  const problem = (data?: Podkop.GetClashApiProxyLatency) =>
    testProblem(
      data ? { success: true, data } : { success: false, error: 'exit 1' },
    );
  it('says nothing of a test that has a result: the tile shows it', () => {
    expect(problem({ result: 'passed', tag: 'a', delay: 5 })).toBeUndefined();
    expect(problem({ result: 'failed', tag: 'a' })).toBeUndefined();
  });
  it('says nothing of a server that is not there any more', () => {
    expect(problem({ result: 'unknown' })).toBeUndefined();
  });
  it('tells a test that goes on, one that was not made, and no answer of the command apart', () => {
    expect(problem({ result: 'not_finished', tag: 'a' })).toContain(
      'The test goes on',
    );
    expect(problem({ result: 'not_tested', tag: 'a' })).toBe(
      'Not tested: the router has no internet connection now.',
    );
    expect(problem()).toBe(
      'The test could not be started. Check that podkop runs.',
    );
  });
});

describe('testAfterCheck', () => {
  const line = (block: Podkop.Block, test?: Podkop.Verdict['test']) =>
    testAfterCheck({ block, source: 'active', test });
  it('says when a verdict and the test after it do not agree', () => {
    expect(line('unreachable', { result: 'passed', delay: 54 })).toBe(
      'The latency test right after the check passed all the same (54 ms): connections go through this server.',
    );
    expect(line('none', { result: 'failed' })).toBe(
      'But the latency test right after the check failed: the check URLs of its rule do not open through this server.',
    );
  });
  it('says nothing when they agree, or when the test told nothing', () => {
    expect(line('unreachable', { result: 'failed' })).toBeUndefined();
    expect(line('none', { result: 'passed', delay: 5 })).toBeUndefined();
    expect(line('none', { result: 'not_tested' })).toBeUndefined();
    expect(line('unreachable')).toBeUndefined();
  });
});

describe('hasNewTest', () => {
  const widget = (...verdicts: Partial<Podkop.Verdict>[]) =>
    ({
      verdicts: Object.fromEntries(
        verdicts.map((verdict, i) => [`s${i}`, verdict]),
      ),
    }) as unknown as IDetectWidget;
  const failed = {
    block: 'unreachable',
    test: { result: 'failed' },
  } as Partial<Podkop.Verdict>;

  it('is true once for a server that was tested after its check', () => {
    expect(hasNewTest(widget(), widget(failed))).toBe(true);
    expect(hasNewTest(widget(failed), widget(failed))).toBe(false);
    expect(
      hasNewTest(
        widget(failed),
        widget({ ...failed, test: { result: 'passed', delay: 5 } }),
      ),
    ).toBe(true);
  });

  it('is false for a verdict without a test', () => {
    expect(hasNewTest(widget(), widget({ block: 'none' }))).toBe(false);
  });
});
