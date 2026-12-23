import { PodkopShellMethods } from '../../methods';
import { logger } from '../../services';
import { renderModal } from '../../../partials';
import { showToast } from '../../../helpers/showToast';
import { mayOpenWindow } from '../answerWindow';

// showLog opens the window with the log of podkop: the action View logs of the diagnostics, and the
// button of the line of the dashboard, each on its tab
export async function showLog(tab: string): Promise<void> {
  const reply = await PodkopShellMethods.checkLogs();
  if (reply.success) {
    // (the log of now, and nobody waits for it any more)
    if (!mayOpenWindow(tab)) return;
    ui.showModal(
      _('View logs'),
      renderModal(reply.data as string, 'view_logs'),
    );
  } else {
    logger.error('[DIAGNOSTIC]', 'showLog', reply);
    showToast(_('Failed to execute!'), 'error');
  }
}
