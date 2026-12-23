import type { Podkop } from '../../types';

// What the buttons of the dashboard do outside it: the page (view/podkop/podkop.js) has the tabs and
// the windows, and the words of the tab Servers for a download that failed. Without them (the page of
// another version still in the browser's cache) the tabs are opened by their links.
export interface PageActions {
  openTab: (tab: string) => void;
  // an option of the settings, with its tab in front
  openSetting?: (option: string) => void;
  // the window of a new source, on the tab Servers
  addServer: () => void;
  downloadFailure?: (state: Podkop.SubscriptionState) => string;
}

function openTab(tab: string) {
  document
    .querySelector<HTMLElement>(`ul.cbi-tabmenu li[data-tab="${tab}"] a`)
    ?.click();
}

let actions: PageActions = { openTab, addServer: () => openTab('source') };

export function setPageActions(own: Partial<PageActions>) {
  actions = { ...actions, ...own };
}

export const pageActions = () => actions;
