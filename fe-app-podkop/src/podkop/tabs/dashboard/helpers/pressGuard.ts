// How long a window that has just opened, or a part of it that has just changed, starts nothing: the
// second tap of a double tap would land on whatever button came under the finger. 500 ms is the time
// Windows waits for a double click by default, the longest of the systems (Android 300 ms, WebKit 350 ms).
export const PRESS_GUARD_MS = 500;

// createPressGuard keeps the buttons of a window that start something from a press that was not meant
// for them. arm() is called when what is under the finger changes; for how long they start nothing then
// is ms.
export function createPressGuard(ms = PRESS_GUARD_MS) {
  let armedAt = -Infinity;
  // The time of a press is when the finger was there: on a slow phone the page comes to it later.
  // (performance.now: the clock of the page only goes forward, whatever the time of day does; a browser
  // whose events have another clock is far ahead of it. Some give an event the time 0 or less, as Safari of
  // iOS 9 and QtWebEngine did: that is no time of a finger, and every press would be too early.)
  const early = (event?: Event): boolean => {
    const now = performance.now();
    const at =
      event && event.timeStamp > 0 ? Math.min(event.timeStamp, now) : now;
    return at - armedAt < ms;
  };
  return {
    arm() {
      armedAt = performance.now();
    },
    // tells a press that came too early
    early,
    // Wraps the handler of a button.
    guard<Args extends unknown[]>(
      press: (event: Event, ...args: Args) => unknown,
    ) {
      return (event: Event, ...args: Args): void => {
        if (!early(event)) press(event, ...args);
      };
    },
  };
}

export type PressGuard = ReturnType<typeof createPressGuard>;
