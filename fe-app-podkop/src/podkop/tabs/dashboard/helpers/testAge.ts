import type { Podkop } from '../../../types';

// What the page says of a test of a server: how old its result is when nobody tests the server now, and
// why a press on "Test latency" brought none.

// agoText tells a time by the seconds since it
function agoText(seconds: number): string {
  return seconds < 3600
    ? _('%d min ago').format(Math.max(1, Math.floor(seconds / 60)))
    : _('%d h ago').format(Math.floor(seconds / 3600));
}

export interface OldTest {
  // how long ago, for the tile, and what that means, for its title and the window of the server
  ago: string;
  text: string;
}

// oldTest is what to say of a server whose last test tells nothing of now; undefined for one whose
// result is of now. at is when the page read the test: its age counts on from then. Which result is
// old is for the backend to say: in a large rule a result of now is minutes old.
export function oldTest(
  { test }: Pick<Podkop.Outbound, 'test'>,
  at: number,
  now: number,
): OldTest | undefined {
  if (test?.result !== 'old') return undefined;
  const ago = agoText(test.age_s + Math.max(0, now - at) / 1000);
  return {
    ago,
    text: (test.delay
      ? _(
          'This number is from the last test, %s. “Test latency” tests the server now.',
        )
      : _(
          'The server did not answer the last test, %s. “Test latency” tests it now.',
        )
    ).format(ago),
  };
}

// testedSince tells whether the last test of a server ended after a moment, both by the clock of the
// browser
export function testedSince(
  { test }: Pick<Podkop.Outbound, 'test'>,
  at: number,
  moment: number,
): boolean {
  return !!test && test.age_s * 1000 < at - moment;
}

// testProblem is what to say of a test that was asked for and brought no result; nothing for one that
// did: the tile shows it, and nothing for a server that is not there any more
export function testProblem(
  reply: Podkop.MethodResponse<Podkop.GetClashApiProxyLatency>,
): string | undefined {
  switch (reply.success ? reply.data?.result : undefined) {
    case 'passed':
    case 'failed':
    case 'unknown':
      return undefined;
    case 'not_finished':
      return _(
        'The server has not answered yet. The test goes on, its result appears here within half a minute.',
      );
    case 'not_tested':
      return notTested();
  }
  return testNotStarted();
}

export const notTested = () =>
  _('Not tested: the router has no internet connection now.');

// no answer of the command tells nothing of the server
export const testNotStarted = () =>
  _('The test could not be started. Check that podkop runs.');

// testAfterCheck is the line of a verdict the last test does not agree with: both are true, of different
// addresses
export function testAfterCheck({
  block,
  test,
}: Podkop.Verdict): string | undefined {
  if (block !== 'none' && test?.result === 'passed')
    return _(
      'The latency test right after the check passed all the same (%d ms): connections go through this server.',
    ).format(test.delay ?? 0);
  if (block === 'none' && test?.result === 'failed')
    return _(
      'But the latency test right after the check failed: the check URLs of its rule do not open through this server.',
    );
  return undefined;
}
