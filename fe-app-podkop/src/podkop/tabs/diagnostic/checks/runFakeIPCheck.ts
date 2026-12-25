import { DIAGNOSTICS_CHECKS_MAP } from './contstants';
import { PodkopShellMethods, RemoteFakeIPMethods } from '../../../methods';
import { IDiagnosticsChecksItem } from '../../../services';
import { Podkop } from '../../../types';
import { updateCheckStore } from './updateCheckStore';
import { getMeta } from '../helpers/getMeta';
import { idleText } from './runSingBoxCheck';

// Why the DNS question of this browser did not come to podkop: the router traces the questions of a
// second check name, which this browser asks for meanwhile. Nothing from a backend that has no such
// command (0.8.29 and earlier).
async function askWhy(): Promise<Podkop.BrowserDnsResult | undefined> {
  const knock = RemoteFakeIPMethods.knockFakeIpRepeatedly();
  try {
    const answer = await PodkopShellMethods.checkBrowserDns(
      knock.label,
      knock.port,
    );
    return answer.success && typeof answer.data?.dns === 'boolean'
      ? answer.data
      : undefined;
  } catch (_e) {
    return undefined;
  } finally {
    knock.stop();
  }
}

// What the reason of the backend means for the one who reads it, and what to do. The router sees who asked,
// not for whom: the device of the browser, or a DNS filter of the home that asks for all its devices. So
// the address is told, with what to do in either case. A rule of the firewall is told last, as nft writes
// it.
function reasonText(why: Podkop.BrowserDnsResult): string {
  const device = why.device ?? '';
  const rule = _('The rule: %s').format(why.rule ?? '');
  const askTheRouter = _(
    'If %s is the device you are on now, set its DNS to automatic; if it is automatic already, the router hands out that server: look at the DHCP and IPv6 settings of the router. If it is a DNS filter of your home (AdGuard Home, Pi-hole), give it the router as its only upstream server.',
  ).format(device);
  switch (why.reason) {
    case 'stopped':
      return _('Podkop is not running: press Start podkop');
    case 'idle':
      return idleText();
    case 'other_server':
      return [
        _(
          'The device %s asks the DNS server %s, not the router, so the sites of the lists open past podkop.',
        ).format(device, why.server ?? ''),
        askTheRouter,
      ].join(' ');
    case 'redirected':
      return why.server
        ? [
            _(
              'The device %s asks the DNS server %s, not the router, and a firewall rule of the router sends its questions to another server, past podkop.',
            ).format(device, why.server),
            askTheRouter,
            _(
              'If that does not help, turn the rule off, or make it lead to port 53 of the router.',
            ),
            rule,
          ].join(' ')
        : [
            _(
              'The device %s asks the router, but a firewall rule of the router sends its DNS questions to another server, past podkop. Turn the rule off, or make it lead to port 53 of the router. If that server is a DNS filter of your home, you can give it the router as its only upstream server instead.',
            ).format(device),
            rule,
          ].join(' ');
    case 'dropped':
      return why.server
        ? [
            _(
              'The device %s asks the DNS server %s, not the router, and a firewall rule of the router drops its questions. Leave the rule as it is: without it the sites of the lists would open past podkop.',
            ).format(device, why.server),
            askTheRouter,
            rule,
          ].join(' ')
        : [
            _(
              'The device %s asks the router, but a firewall rule of the router drops its DNS questions. Change the rule so that they come to port 53 of the router.',
            ).format(device),
            rule,
          ].join(' ');
    case 'router':
      return _(
        'The DNS questions of the device %s reach the router, but the DNS server there does not pass them to podkop. If AdGuard Home or another DNS filter runs on the router, or you set up its DNS yourself, give it 127.0.0.42 as its only upstream server. Otherwise restart podkop.',
      ).format(device);
    case 'none':
      return _(
        'No DNS question of this browser came to the router, and the router cannot tell why. Usual reasons: a secure DNS of the browser or phone (turn it off); a DNS server of your home, AdGuard Home or Pi-hole, that does not ask the router (give it the router as its only upstream server); or this page was opened from outside, over Tailscale or another VPN: then all may be well at home.',
      );
    default:
      return _(
        'The DNS question of this browser did not come to podkop, and the router cannot tell why. The global check may tell more.',
      );
  }
}

// The lines of this browser: its DNS and its connection when both came to podkop. A question that did
// not come leaves nothing to say of the connection: one line, with the reason the router found. When
// the router cannot blame anything of the LAN it is a warning. Without a reason (an earlier backend)
// both lines, as they were.
export function browserItems(
  dns: boolean,
  connection: boolean,
  why?: Podkop.BrowserDnsResult,
): IDiagnosticsChecksItem[] {
  if (!dns && why)
    return [
      {
        state: ['none', 'lost', 'unknown'].includes(why.reason ?? 'unknown')
          ? 'warning'
          : 'error',
        key: _('Browser DNS is not routed through podkop'),
        value: '',
        note: reasonText(why),
      },
    ];
  return [
    {
      state: dns ? 'success' : 'error',
      key: dns
        ? _('Browser DNS is routed through podkop')
        : _('Browser DNS is not routed through podkop'),
      value: '',
    },
    connection
      ? {
          state: 'success',
          key: _('Browser is using FakeIP correctly'),
          value: '',
        }
      : {
          state: 'error',
          key: _('Browser is not using FakeIP'),
          value: '',
          ...(dns && {
            note: _(
              'The DNS question of this browser came to podkop, its connection did not. The global check tells what became of it.',
            ),
          }),
        },
  ];
}

export async function runFakeIPCheck(label: string) {
  const { order, title, code } = DIAGNOSTICS_CHECKS_MAP.FAKEIP;

  updateCheckStore({
    order,
    code,
    title,
    description: _('Checking, please wait'),
    state: 'loading',
    items: [],
  });

  const [routerFakeIPResponse, browserResponse] = await Promise.all([
    PodkopShellMethods.checkFakeIP(),
    PodkopShellMethods.checkFakeIPClient(label),
  ]);

  const router = Boolean(
    routerFakeIPResponse.success && routerFakeIPResponse.data.fakeip,
  );
  let dns = Boolean(browserResponse.success && browserResponse.data.dns);
  let connection = Boolean(
    browserResponse.success && browserResponse.data.connection,
  );

  // only a browser whose question did not come waits for the reason; one whose second question
  // came has lost the first
  let why: Podkop.BrowserDnsResult | undefined;
  if (!dns) {
    why = await askWhy();
    if (why?.dns) {
      dns = true;
      connection = Boolean(why.connection);
    }
  }

  const { state, description } = getMeta({
    atLeastOneGood: router || dns || connection,
    allGood: router && dns && connection,
  });

  updateCheckStore({
    order,
    code,
    title,
    description,
    state,
    items: [
      {
        state: router ? 'success' : 'warning',
        key: router
          ? _('Router DNS is routed through podkop')
          : _('Router DNS is not routed through podkop'),
        value: '',
      },
      ...browserItems(dns, connection, why),
    ],
  });
}
