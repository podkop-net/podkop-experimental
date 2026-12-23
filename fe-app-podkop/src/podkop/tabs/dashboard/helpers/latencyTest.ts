import type { Podkop } from '../../../types';
import { BLOCK_TAG } from '../../../methods/custom/ruleTiles';
import { notTested, testNotStarted, testProblem } from './testAge';

// The calls of the backend: a round of the servers of a rule, and the test of one server (of a selector
// the one its connections go to now)
export interface LatencyCalls {
  group: (
    selector: string,
  ) => Promise<Podkop.MethodResponse<Podkop.GetClashApiGroupLatency>>;
  server: (
    tag: string,
  ) => Promise<Podkop.MethodResponse<Podkop.GetClashApiProxyLatency>>;
}

export interface LatencyTest {
  // what to tell the user: the results themselves are on the tiles
  problem?: string;
  // the servers whose results are still to come
  waits: string[];
}

// testServers has the servers of a rule tested, at a press on "Test latency". A rule of one server has no
// round, and the test of the server alone tells why there is no result.
export async function testServers(
  { code, outbounds }: Podkop.OutboundGroup,
  calls: LatencyCalls,
): Promise<LatencyTest> {
  // (the block of a rule whose sources name no server now is no server either)
  if (outbounds.every((outbound) => outbound.code === BLOCK_TAG))
    return { waits: [] };
  if (outbounds.length === 1) {
    const reply = await calls.server(outbounds[0].code);
    return {
      problem: testProblem(reply),
      waits:
        reply.success && reply.data?.result === 'not_finished'
          ? [outbounds[0].code]
          : [],
    };
  }
  const round = await calls.group(code);
  if (!round.success || !round.data)
    return { problem: testNotStarted(), waits: [] };
  if (round.data.result === 'not_tested')
    return { problem: notTested(), waits: [] };
  if (Object.keys(round.data).length) return { waits: [] };
  // no server is named: none of them answered; or a round of the rule was under way, and another one
  // follows it with the answers to this press; or the router is without a network, which the test of the
  // server in use tells. (Of a rule on Block it tells nothing: there is no server in use to test.)
  const one = await calls.server(code);
  if (
    one.success &&
    one.data?.result === 'not_tested' &&
    one.data.tag !== BLOCK_TAG
  )
    return { problem: testProblem(one), waits: [] };
  return {
    waits: outbounds.filter(({ test }) => test).map((server) => server.code),
  };
}
