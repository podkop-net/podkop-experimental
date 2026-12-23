// The time of day a check was made, from its age: the router tells ages only, as its clock jumps at
// the first synchronisation. HH:MM of the browser's zone, with the day in front when it was not
// within the last 20 hours: a time alone would then be read as today's.
const DAY_AFTER_MS = 20 * 3600 * 1000;

export function clockAt(time: number, now: number): string {
  const date = new Date(time);
  const two = (n: number) => String(n).padStart(2, '0');
  const clock = `${two(date.getHours())}:${two(date.getMinutes())}`;
  return Math.abs(now - time) < DAY_AFTER_MS
    ? clock
    : `${two(date.getDate())}.${two(date.getMonth() + 1)} ${clock}`;
}
