// The errors of the backend are raised as notices from the system log (core.service), and what an apply
// came to is told by the apply bar: one failure is told once. What the bar tells is not raised, and while
// it waits for the result of an apply the log is not read (barWaits): it is not known yet what the bar
// tells, and a line taken out of the log then would be gone when LuCI loads the page again.

let waiting = false;
let told = '';

// the text of a line of the log without its level and its time: "[error] set up the firewall: ..."
const plain = (text: string) =>
  text
    .replace(/^.*?\[(error|fatal)\]\s*/i, '')
    .replace(/\s+/g, ' ')
    .trim();

// barTells is what the bar says now: it waits, or the message of the backend it shows. A message
// dismissed was told all the same.
export function barTells(state: { waiting: boolean; message?: string }): void {
  waiting = state.waiting;
  if (state.message) told = state.message.replace(/\s+/g, ' ').trim();
}

// barWaits tells that the bar waits for the result of an apply
export const barWaits = (): boolean => waiting;

// toldByBar tells whether the bar tells an error of the log
export const toldByBar = (text: string): boolean =>
  !!told && told.includes(plain(text));
