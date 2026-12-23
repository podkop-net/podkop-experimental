import type { Podkop } from '../../../types';

// ratesOf are the rates of two answers of the backend's stats: the bytes between them over the time
// between them, by the backend's clock. None without the one before (the first answer, or the first
// after the page was hidden), or while nothing runs. Counts that went down are those of a sing-box
// started since: no rate.
export function ratesOf(
  current: Podkop.Stats | undefined,
  previous: Podkop.Stats | undefined,
): { up: number; down: number } | undefined {
  if (!current?.running || !previous?.running) return undefined;
  const seconds = (current.at - previous.at) / 1000;
  const rate = (now: number, before: number) =>
    seconds > 0 && now >= before ? Math.round((now - before) / seconds) : 0;
  return {
    up: rate(current.up, previous.up),
    down: rate(current.down, previous.down),
  };
}
