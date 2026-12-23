import { onMount } from '../../helpers';
import { logger, store } from '../services';

interface ITab {
  // the name of the tab (the type of its section), and the element that is its page
  name: string;
  element: string;
  mounted: () => boolean;
  mount: () => void;
  unmount: () => void;
}

// createTabController makes the start of a tab whose page is drawn by the bundle. It starts once a
// page: LuCI asks the value of the dummy field that starts it at every render and after every save, and
// each start used to add a listener of the tabs that was never taken away (each opening of the tab
// did its work as many times). The tab mounts at every opening and unmounts when another tab opens;
// a render of LuCI while it is open (after a save) mounts it again once, on the new elements.
export function createTabController(tab: ITab): () => Promise<void> {
  let started = false;
  let remounting = false;
  const isCurrent = () => store.get().tabService.current === tab.name;
  const open = () =>
    onMount(tab.element).then(() => {
      if (isCurrent() && !tab.mounted()) tab.mount();
    });

  return async () => {
    if (started) {
      if (tab.mounted() && !remounting) {
        remounting = true;
        onMount(tab.element, document.getElementById(tab.element)).then(() => {
          remounting = false;
          if (tab.mounted()) tab.mount();
        });
      }
      return;
    }
    started = true;

    store.subscribe((next, prev, diff) => {
      if (
        !diff.tabService ||
        next.tabService.current === prev.tabService.current
      ) {
        return;
      }
      logger.debug('[TABS]', `${tab.name}, active:`, next.tabService.current);
      if (isCurrent()) {
        open();
      } else if (tab.mounted()) {
        tab.unmount();
      }
    });

    open();
  };
}
