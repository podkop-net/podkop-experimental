import { TabServiceInstance } from './tab.service';
import { store } from './store.service';
import { logger } from './logger.service';
import { isPodkopError, watchLog } from './logWatch.service';
import { barWaits, toldByBar } from '../toldByBar';

export function coreService() {
  TabServiceInstance.onChange((activeId, tabs) => {
    logger.info('[TAB]', activeId);
    store.set({
      tabService: {
        current: activeId || '',
        all: tabs.map((tab) => tab.id),
      },
    });
  });

  // the errors of the backend are raised from the system log, but for those the apply bar tells
  watchLog((line) => {
    if (!isPodkopError(line)) return;
    const text = line.msg.replace(/^podkop(\[\d+\])?:\s*/, '');
    if (!toldByBar(text))
      ui.addNotification('Podkop Error', E('div', {}, [text]), 'error');
  }, barWaits);
}
