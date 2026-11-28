import { Podkop } from '../../types';

// The global check reports by its deadline; the outbounds it could not test by then are told as
// not tested in time, their tests go on in the backend, and the line after them names the job:
// "⏳ 2 of 5 not tested in time: their tests go on in the background (podkop
// outbound_check_state <id>)". The page asks the job and puts each line in the place of the one
// that waited.

const JOB = /\(podkop outbound_check_state ([0-9a-f]{12})\)/;
const SUMMARY =
  /^⏳ (\d+) of (\d+) not tested in time: their tests go on in the background \(podkop outbound_check_state [0-9a-f]{12}\)$/m;
const UNPLANNED =
  /^⏳ The outbounds were not tested in time: .*\(podkop outbound_check_state [0-9a-f]{12}\)$/m;

// how often the job is asked, and the most it is asked for past what it says it may take
export const LATE_POLL_MS = 1000;
const LATE_SLACK_MS = 5000;
const LATE_MOST_MS = 60000;

// the job the report names, when it names one
export function lateCheckId(report: string): string | undefined {
  return JOB.exec(report)?.[1];
}

// the report with what the job has come to: each line that waited in the place of the line it
// has come to; the line that named the job, once the job is done, says that they were tested
export function fillLateOutbounds(
  report: string,
  check: Podkop.OutboundCheck,
): string {
  let text = report;
  // the report came before the Clash API told what to test: the lines of the job, in its place
  if (check.planned && UNPLANNED.test(text)) {
    const lines = [...(check.lines ?? [])];
    if (check.pending > 0) {
      lines.push(
        `⏳ ${check.pending} of ${check.items?.length ?? 0} not tested in time: their tests go on in the background (podkop outbound_check_state ${check.id})`,
      );
    }
    text = text.replace(UNPLANNED, () => lines.join('\n'));
  }
  for (const item of check.items ?? []) {
    if (item.line !== item.waiting)
      text = text.split(item.waiting).join(item.line);
  }
  if (check.done) {
    text = text.replace(
      SUMMARY,
      (_match, late: string, all: string) =>
        `ℹ️ ${late} of ${all} tested after the report, in the background`,
    );
  }
  return text;
}

// asks the job until it is done, the code element is gone (the modal closed) or the job's time
// is over, and shows each answer in code
export async function fillInLateOutbounds(
  code: Element,
  report: string,
  id: string,
  // PodkopShellMethods.outboundCheckState; given, so that this file needs no LuCI to be tested
  ask: (id: string) => Promise<Podkop.MethodResponse<Podkop.OutboundCheck>>,
  wait: (ms: number) => Promise<void> = (ms) =>
    new Promise((resolve) => setTimeout(resolve, ms)),
  shown: () => boolean = () => code.isConnected,
): Promise<string> {
  let text = report;
  let until = Date.now() + LATE_MOST_MS;
  while (Date.now() < until && shown()) {
    await wait(LATE_POLL_MS);
    if (!shown()) break;
    const state = await ask(id);
    // the backend has restarted or forgotten the job: the report stays as it is
    if (!state.success) break;
    text = fillLateOutbounds(text, state.data);
    code.textContent = text;
    if (state.data.done) break;
    until = Math.min(until, Date.now() + state.data.left_ms + LATE_SLACK_MS);
  }
  return text;
}
