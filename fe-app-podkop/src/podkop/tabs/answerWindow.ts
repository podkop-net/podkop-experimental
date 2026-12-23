import { store } from '../services';
import { showToast } from '../../helpers/showToast';

// LuCI has one window, and an answer that took its time may find the user elsewhere: on another tab, or
// in the window of a rule. Opened over it, a report took its place, and what was typed there was lost.

const LOOK_MS = 500;
let waiting: ReturnType<typeof setInterval> | undefined;

// mayOpenWindow tells whether a window asked for on this tab may open: the tab is still the open one, and
// no other window is on the page but a report as itself (partials/modal/renderModal.ts).
export function mayOpenWindow(tab: string): boolean {
  return (
    store.get().tabService.current === tab &&
    (!document.body.classList.contains('modal-overlay-active') ||
      !!document.querySelector('#modal_overlay .pdk-partial-modal__body'))
  );
}

// openWhenFree opens a window that took long to come: at once, or else as soon as it may, and tells that
// it is there
export function openWhenFree(tab: string, open: () => void, there: string) {
  clearInterval(waiting);
  if (mayOpenWindow(tab)) {
    open();
    return;
  }
  showToast(there, 'success', 5000);
  waiting = setInterval(() => {
    if (!mayOpenWindow(tab)) return;
    clearInterval(waiting);
    open();
  }, LOOK_MS);
}
