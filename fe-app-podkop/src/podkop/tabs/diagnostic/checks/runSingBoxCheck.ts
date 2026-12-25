import { DIAGNOSTICS_CHECKS_MAP } from './contstants';
import { PodkopShellMethods } from '../../../methods';
import { updateCheckStore } from './updateCheckStore';
import { getMeta } from '../helpers/getMeta';

// what the second line says: the state, and the next step where it is this line that is wrong (a
// podkop that does not run listens nowhere, and the first line says what to press)
function listeningText(running: boolean, listening: boolean): string {
  if (listening) {
    return _('Podkop listens for the DNS of the LAN and the transparent proxy');
  }
  return running
    ? _(
        'Podkop runs, but does not listen for the DNS of the LAN or the transparent proxy: press Restart podkop',
      )
    : _(
        'Podkop does not listen for the DNS of the LAN and the transparent proxy',
      );
}

// a podkop whose sing-box does not run (0.8.30 on tells it apart from one that is stopped): to press
// Start does nothing then
export function idleText(): string {
  return _(
    'Podkop runs, but routes nothing yet: no rule has a server, the settings cannot be used, or sing-box has not started. The top of the Dashboard tells which.',
  );
}

export async function runSingBoxCheck() {
  const { order, title, code } = DIAGNOSTICS_CHECKS_MAP.SINGBOX;

  updateCheckStore({
    order,
    code,
    title,
    description: _('Checking, please wait'),
    state: 'loading',
    items: [],
  });

  const singBoxChecks = await PodkopShellMethods.checkSingBox();

  if (!singBoxChecks.success) {
    updateCheckStore({
      order,
      code,
      title,
      description: _('Cannot receive checks result'),
      state: 'error',
      items: [],
    });

    throw new Error('Podkop checks failed');
  }

  const data = singBoxChecks.data;

  // podkop has sing-box inside: what is asked is whether it runs and listens where the DNS
  // of the LAN and the firewall send to (installed, version, service and autostart of a
  // separate sing-box mean nothing here)
  const running = Boolean(data.sing_box_process_running);
  const listening = Boolean(data.sing_box_ports_listening);
  const allGood = running && listening;
  const atLeastOneGood = running || listening;

  const { state, description } = getMeta({ atLeastOneGood, allGood });

  updateCheckStore({
    order,
    code,
    title,
    description,
    state,
    items: [
      {
        state: running ? 'success' : 'error',
        key: running
          ? _('Podkop is running')
          : data.sing_box_idle
            ? idleText()
            : _('Podkop is not running: press Start podkop'),
        value: '',
      },
      {
        state: listening ? 'success' : 'error',
        key: listeningText(running, listening),
        value: '',
      },
    ],
  });

  if (!running) {
    throw new Error('Podkop checks failed');
  }
}
