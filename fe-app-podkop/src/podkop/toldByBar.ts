// The errors of the backend are raised as notices from the system log (core.service), and what an apply
// came to is told by the apply bar: one failure is told once. What the bar tells is not raised, and while
// it waits for the result of an apply an error is held back until it is known what the bar tells.

let waiting = false;
let told = '';
let held: { text: string; raise: () => void }[] = [];

// the text of a line of the log without its level and its time: "[error] set up the firewall: ..."
const plain = (text: string) =>
  text
    .replace(/^.*?\[(error|fatal)\]\s*/i, '')
    .replace(/\s+/g, ' ')
    .trim();

const isTold = (text: string) => !!told && told.includes(plain(text));

// barTells is what the bar says now: it waits, or the message of the backend it shows. A message
// dismissed was told all the same.
export function barTells(state: { waiting: boolean; message?: string }): void {
  waiting = state.waiting;
  if (state.message) told = state.message.replace(/\s+/g, ' ').trim();
  if (waiting) return;
  const lines = held;
  held = [];
  lines.forEach(({ text, raise }) => raiseUntold(text, raise));
}

// raiseUntold runs raise for an error the bar does not tell
export function raiseUntold(text: string, raise: () => void): void {
  if (waiting) held.push({ text, raise });
  else if (!isTold(text)) raise();
}
