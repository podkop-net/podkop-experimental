import { PodkopShellMethods } from '../../methods';
import { logger } from '../../services';
import { renderModal } from '../../../partials';
import { showToast } from '../../../helpers/showToast';

// showLog opens the window with the log of podkop: the action View logs of the diagnostics, and the
// button of the line of the dashboard
export async function showLog(): Promise<void> {
  const reply = await PodkopShellMethods.checkLogs();
  if (reply.success) {
    ui.showModal(
      _('View logs'),
      renderModal(reply.data as string, 'view_logs'),
    );
  } else {
    logger.error('[DIAGNOSTIC]', 'showLog', reply);
    showToast(_('Failed to execute!'), 'error');
  }
}
