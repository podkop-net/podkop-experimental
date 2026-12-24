import { executeShellCommand } from '../../../helpers';
import { callBaseMethod } from './callBaseMethod';
import { ClashAPI, Podkop } from '../../types';
import { loadArguments } from '../../../validators/validateRequestHeader';

export const PodkopShellMethods = {
  checkDNSAvailable: async () =>
    callBaseMethod<Podkop.DnsCheckResult>(
      Podkop.AvailableMethods.CHECK_DNS_AVAILABLE,
    ),
  checkFakeIP: async () =>
    callBaseMethod<Podkop.FakeIPCheckResult>(
      Podkop.AvailableMethods.CHECK_FAKEIP,
    ),
  checkFakeIPClient: async (label: string) =>
    callBaseMethod<Podkop.FakeIPClientCheckResult>(
      Podkop.AvailableMethods.CHECK_FAKEIP_CLIENT,
      [label],
    ),
  // with a label and a port this browser opens connections to meanwhile (knockFakeIpRepeatedly);
  // the backend waits up to 5 s for one
  checkBrowserDns: async (label: string, port: number) =>
    callBaseMethod<Podkop.BrowserDnsResult>(
      Podkop.AvailableMethods.CHECK_BROWSER_DNS,
      [label, String(port)],
    ),
  checkNftRules: async (label: string) =>
    callBaseMethod<Podkop.NftRulesCheckResult>(
      Podkop.AvailableMethods.CHECK_NFT_RULES,
      [label],
    ),
  getStatus: async () =>
    callBaseMethod<Podkop.GetStatus>(Podkop.AvailableMethods.GET_STATUS),
  // the state of the rules by the command of the program, which says also that no backend runs
  // (the running one is asked by the method rules, methods/custom/getRules)
  rules: async () =>
    callBaseMethod<Podkop.RulesReport>(Podkop.AvailableMethods.RULES),
  checkSingBox: async () =>
    callBaseMethod<Podkop.SingBoxCheckResult>(
      Podkop.AvailableMethods.CHECK_SING_BOX,
    ),
  getSingBoxStatus: async () =>
    callBaseMethod<Podkop.GetSingBoxStatus>(
      Podkop.AvailableMethods.GET_SING_BOX_STATUS,
    ),
  getClashApiProxies: async () =>
    callBaseMethod<ClashAPI.Proxies>(Podkop.AvailableMethods.CLASH_API, [
      Podkop.AvailableClashAPIMethods.GET_PROXIES,
    ]),
  // the wait of each check URL: the backend tries a second one when the first does not answer,
  // one after the other, both within 12 s (oneOffBudget), under the 15 s of the call
  getClashApiProxyLatency: async (tag: string) =>
    callBaseMethod<Podkop.GetClashApiProxyLatency>(
      Podkop.AvailableMethods.CLASH_API,
      [Podkop.AvailableClashAPIMethods.GET_PROXY_LATENCY, tag, '5000'],
    ),
  // the test of a rule's selector is a round of the rule's URL test (or its one server alone,
  // 5 s a URL); this is the deadline of the whole round in sing-box, as groupWaitMax of the
  // backend: dead servers first in a long list hold the slots, and a shorter round never
  // reaches the live ones
  getClashApiGroupLatency: async (tag: string) =>
    callBaseMethod<Podkop.GetClashApiGroupLatency>(
      Podkop.AvailableMethods.CLASH_API,
      [Podkop.AvailableClashAPIMethods.GET_GROUP_LATENCY, tag, '12000'],
    ),
  setClashApiGroupProxy: async (group: string, proxy: string) =>
    callBaseMethod<Podkop.ChoiceReply>(Podkop.AvailableMethods.CLASH_API, [
      Podkop.AvailableClashAPIMethods.SET_GROUP_PROXY,
      group,
      proxy,
    ]),
  restart: async () =>
    callBaseMethod<unknown>(
      Podkop.AvailableMethods.RESTART,
      [],
      '/etc/init.d/podkop',
    ),
  start: async () =>
    callBaseMethod<unknown>(
      Podkop.AvailableMethods.START,
      [],
      '/etc/init.d/podkop',
    ),
  stop: async () =>
    callBaseMethod<unknown>(
      Podkop.AvailableMethods.STOP,
      [],
      '/etc/init.d/podkop',
    ),
  enable: async () =>
    callBaseMethod<unknown>(
      Podkop.AvailableMethods.ENABLE,
      [],
      '/etc/init.d/podkop',
    ),
  disable: async () =>
    callBaseMethod<unknown>(
      Podkop.AvailableMethods.DISABLE,
      [],
      '/etc/init.d/podkop',
    ),
  // with the label and the port of a check name this browser opens connections to while
  // the report is made, the report tells what became of them (it waits up to 5 s for one)
  globalCheck: async (label?: string, port?: number) =>
    callBaseMethod<unknown>(
      Podkop.AvailableMethods.GLOBAL_CHECK,
      label && port ? [label, String(port)] : [],
      '/usr/bin/podkop',
      // LuCI aborts a call after 20 s whatever is asked here
      19000,
    ),
  // how the tests of the outbounds a global check could not wait for go on in the backend
  outboundCheckState: async (id: string) =>
    callBaseMethod<Podkop.OutboundCheck>(
      Podkop.AvailableMethods.OUTBOUND_CHECK_STATE,
      [id],
    ),
  // the version of the backend that runs (of the installed program when none runs), '' when
  // nothing answers. A line of text, not JSON, which a build named by its date (0.24112026) is
  showVersion: async () => {
    const { stdout } = await executeShellCommand({
      command: '/usr/bin/podkop',
      args: [Podkop.AvailableMethods.SHOW_VERSION],
    });
    return stdout.trim();
  },
  showSingBoxConfig: async () =>
    callBaseMethod<unknown>(Podkop.AvailableMethods.SHOW_SING_BOX_CONFIG),
  checkLinks: async (links: string[]) =>
    callBaseMethod<Podkop.LinkCheck[]>(
      Podkop.AvailableMethods.CHECK_LINKS,
      links,
    ),
  checkLogs: async () =>
    callBaseMethod<unknown>(Podkop.AvailableMethods.CHECK_LOGS),
  getSystemInfo: async () =>
    callBaseMethod<Podkop.GetSystemInfo>(
      Podkop.AvailableMethods.GET_SYSTEM_INFO,
    ),
  getSingBoxFeatures: async () =>
    callBaseMethod<string[]>(Podkop.AvailableMethods.GET_SING_BOX_FEATURES),
  getCommunityLists: async () =>
    callBaseMethod<Podkop.CommunityLists>(
      Podkop.AvailableMethods.COMMUNITY_LISTS,
    ),
  // the router downloads the list of an address of the form: directly, or through its
  // servers when the provider is blocked; LuCI aborts a call after 20 s
  subscriptionLoad: async (address: string, request?: Podkop.ListRequest) =>
    callBaseMethod<Podkop.SubscriptionPreview>(
      Podkop.AvailableMethods.SUBSCRIPTION_LOAD,
      loadArguments(address, request),
      '/usr/bin/podkop',
      19000,
    ),
  // the same as a job of the router the page asks about: a download is not bound by the 20 s
  // of a call (start, state, cancel; each answers at once)
  subscriptionLoadStart: async (
    address: string,
    request?: Podkop.ListRequest,
  ) =>
    callBaseMethod<Podkop.LoadJob>(
      Podkop.AvailableMethods.SUBSCRIPTION_LOAD_START,
      loadArguments(address, request),
      '/usr/bin/podkop',
      5000,
    ),
  subscriptionLoadState: async (id: string) =>
    callBaseMethod<Podkop.LoadJob>(
      Podkop.AvailableMethods.SUBSCRIPTION_LOAD_STATE,
      [id],
      '/usr/bin/podkop',
      5000,
    ),
  subscriptionLoadCancel: async (id: string) =>
    callBaseMethod<Podkop.LoadJob>(
      Podkop.AvailableMethods.SUBSCRIPTION_LOAD_CANCEL,
      [id],
      '/usr/bin/podkop',
      5000,
    ),
  subscriptionStatus: async () =>
    callBaseMethod<Podkop.SubscriptionState[]>(
      Podkop.AvailableMethods.SUBSCRIPTION_STATUS,
    ),
  // starts a download of the list of a subscription now; subscriptionStatus tells how it goes
  subscriptionUpdateStart: async (name: string) =>
    callBaseMethod<Podkop.SubscriptionState[]>(
      Podkop.AvailableMethods.SUBSCRIPTION_UPDATE_START,
      [name],
      '/usr/bin/podkop',
      10000,
    ),
  groupCheck: async (check: Podkop.GroupCheck) =>
    callBaseMethod<Podkop.GroupPreview>(
      Podkop.AvailableMethods.GROUP_CHECK,
      [JSON.stringify(check)],
      '/usr/bin/podkop',
      19000,
    ),
};
