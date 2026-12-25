// eslint-disable-next-line @typescript-eslint/no-namespace
export namespace ClashAPI {
  export interface ProxyHistoryEntry {
    time: string;
    delay: number;
  }

  export interface ProxyBase {
    type: string;
    name: string;
    udp: boolean;
    history: ProxyHistoryEntry[];
    now?: string;
    all?: string[];
    // the end of all that a delay test of a URL test leaves out
    fallbacks?: string[];
    // what the loss probes of a server counted (podkop-engine urltest modes)
    loss?: ProxyLoss;
    // the mode of a URL test other than fastest: loss or balance
    mode?: string;
    // the servers of a balance and the devices each carries
    balance?: { name: string; devices: number }[];
  }

  export interface ProxyLoss {
    windows?: {
      hours: number;
      probes: number;
      segments: number;
      lost: number;
    }[];
    rtt?: number;
    not_counted?: string;
  }

  export interface Proxies {
    proxies: Record<string, ProxyBase>;
    // what the outbounds are (the backend's plan.Tags), added by podkop: the tags are made of
    // the names of the rules and the sources and are not taken apart
    podkop_tags?: Podkop.Tags;
    // the last test of each server by its tag; one that was never tested has no entry
    podkop_tests?: Record<string, Podkop.ServerTest>;
  }
}

// eslint-disable-next-line @typescript-eslint/no-namespace
export namespace Podkop {
  // Available commands:
  // start                   Start podkop service
  // stop                    Stop podkop service
  // reload                  Reload podkop configuration
  // restart                 Restart podkop service
  // enable                  Enable podkop autostart
  // disable                 Disable podkop autostart
  // main                    Run main podkop process
  // list_update             Update domain lists
  // check_proxy             Check proxy connectivity
  // check_nft               Check NFT rules
  // check_nft_rules         Check NFT rules status
  // check_sing_box          Check sing-box installation and status
  // check_logs              Show podkop logs from system journal
  // check_sing_box_logs     Show sing-box logs
  // check_fakeip            Test FakeIP on router
  // clash_api               Clash API interface for managing proxies and groups
  // show_config             Display current podkop configuration
  // show_version            Show podkop version
  // show_sing_box_config    Show sing-box configuration
  // show_sing_box_version   Show sing-box version
  // show_system_info        Show system information
  // get_status              Get podkop service status
  // get_sing_box_status     Get sing-box service status
  // check_dns_available     Check DNS server availability
  // global_check            Run global system check

  export enum AvailableMethods {
    CHECK_DNS_AVAILABLE = 'check_dns_available',
    CHECK_FAKEIP = 'check_fakeip',
    CHECK_FAKEIP_CLIENT = 'check_fakeip_client',
    CHECK_BROWSER_DNS = 'check_browser_dns',
    CHECK_NFT_RULES = 'check_nft_rules',
    GET_STATUS = 'get_status',
    CHECK_SING_BOX = 'check_sing_box',
    GET_SING_BOX_STATUS = 'get_sing_box_status',
    CLASH_API = 'clash_api',
    RESTART = 'restart',
    START = 'start',
    STOP = 'stop',
    ENABLE = 'enable',
    DISABLE = 'disable',
    GLOBAL_CHECK = 'global_check',
    SHOW_SING_BOX_CONFIG = 'show_sing_box_config',
    SHOW_VERSION = 'show_version',
    CHECK_LINKS = 'check_links',
    CHECK_LOGS = 'check_logs',
    GET_SYSTEM_INFO = 'get_system_info',
    GET_SING_BOX_FEATURES = 'get_sing_box_features',
    SUBSCRIPTION_LOAD = 'subscription_load',
    SUBSCRIPTION_LOAD_START = 'subscription_load_start',
    SUBSCRIPTION_LOAD_STATE = 'subscription_load_state',
    SUBSCRIPTION_LOAD_CANCEL = 'subscription_load_cancel',
    SUBSCRIPTION_STATUS = 'subscription_status',
    SUBSCRIPTION_UPDATE_START = 'subscription_update_start',
    GROUP_CHECK = 'group_check',
    COMMUNITY_LISTS = 'community_lists',
    OUTBOUND_CHECK_STATE = 'outbound_check_state',
    RULES = 'rules',
  }

  // the community lists a rule can take (community_lists): the names built into the backend and
  // those of the latest release of allow-domains it asked for (released; empty before the first
  // asking that answered)
  export interface CommunityLists {
    lists: string[];
    release?: string;
    fetched?: string;
    built_in: string[];
    released: string[];
  }

  export enum AvailableClashAPIMethods {
    GET_PROXIES = 'get_proxies',
    GET_PROXY_LATENCY = 'get_proxy_latency',
    GET_GROUP_LATENCY = 'get_group_latency',
    SET_GROUP_PROXY = 'set_group_proxy',
  }

  // the block a server is under, from the backend's detector (detect.Verdict)
  export type Block =
    | 'none'
    | 'limit'
    // passive only (engine r31's download test): flows go on past the limit, but slowly
    | 'throttle'
    | 'freeze'
    | 'wrongparams'
    | 'rejected'
    | 'hellodrop'
    | 'pathblock'
    | 'dead'
    | 'unreachable'
    | 'unknown';

  export type VerdictNote =
    | 'needs_mlkem'
    | 'fp_switched'
    | 'handshake_failed'
    // with a freeze: the connections to the server send another hello than the frozen one, or that
    // very one; neither when it is not known
    | 'cured'
    | 'hello_in_use'
    | 'clock_suspect'
    | 'burst_any_fp'
    | 'uplink_down'
    | 'dns_failed'
    // with dns_failed: no DNS server answered at all
    | 'dns_silent'
    | 'target_failed'
    | 'download_test'
    | 'inconclusive'
    | 'some_lost'
    | 'through_detour'
    | 'not_applicable'
    | 'probe_hello_refused'
    | 'relay_silent'
    | 'tls_cert'
    | 'stand_in'
    | 'upgrade_in_dial'
    // with a limit: the server has no TLS handshake over TCP (no TLS, or QUIC): no mask acts on it
    | 'no_mask'
    | 'server_silent'
    // with a pathblock: what got no answer from here was the hello (TCP connected)
    | 'hello_drop'
    // with a hello drop: the hello cut into small records (the treatment hello_cut) went through,
    // got no answer either, or could not be sent (no TCP at that moment)
    | 'cut_passes'
    | 'cut_fails'
    | 'cut_untested'
    // with a hello drop: the hello that got no answer was cut so already (the treatment, or the source)
    | 'cut_on';

  // what the page shows of a verdict; the English why of the backend is for logs and the CLI
  export interface Verdict {
    block: Block;
    source: 'passive' | 'active';
    notes?: VerdictNote[];
    fp?: string;
    // limit: around where flows are cut (0 or absent: not known, the download test stopped before
    // the answer came)
    kb?: number;
    // throttle: the speed of the download test after its first 20 KB, KB a second
    kbs?: number;
    n?: number;
    // pathblock: the tag of the working server the server answered through
    via?: string;
    // the test of the server after its check, where the verdict and the last delay did not agree
    test?: { result: TestResult; delay?: number };
  }

  // a verdict as the method detect answers it
  export interface VerdictReply extends Verdict {
    // seconds since the probe, of a verdict of a probe; absent when 0
    age?: number;
    why?: string;
  }

  // the treatment set on a server (detect.Cure / model.Cure). spoof = tls.spoof for the limit;
  // record_fragment is the freeze cure that keeps the fingerprint; detour connects a server whose
  // path from here is cut through the working server it answered through; hello_cut gets a hello that
  // is dropped whole past the box (finalmask: small records in two TCP pieces). spoof needs the server's
  // own socket, so the backend refuses it through a proxy (an interface gives one); hello_cut needs the
  // server's own dialer, refused through any other source.
  export type CureKind = 'spoof' | 'record_fragment' | 'hello_cut' | 'detour';

  export interface Cure {
    kind: CureKind;
    // only for spoof: the whitelisted name put on the wire
    sni?: string;
    // only for detour: the source the server connects through, and the tag of the live server of
    // it the treatment names (none for a treatment of 0.8.13, which goes through the whole source)
    through?: string;
    relay?: string;
  }

  // a server's stable identity, the path it is reached through, and its stored cure, as the detect
  // report carries them beside the verdicts (keyed by the same tag the page uses as outbound.code)
  export interface ServerCure {
    // the tag-stripped stable identity (detect.Server.Hash); the cure key and a render-time guard
    hash: string;
    // the through-source name; '' means the server is reached directly, matches plan TagOf.Via
    via: string;
    // the source of via is an interface: the server has its own socket, a mask works
    via_interface?: boolean;
    // the source the server comes from
    source?: string;
    cure?: Cure;
  }

  // the answer of the method detect of the object podkop on ubus
  export interface DetectReport {
    verdicts: Record<string, VerdictReply>;
    probing: string;
    queued: string[];
    noprobe: string[];
    // every probe-eligible server, and any server that merely has a cure stored (so the badge
    // renders without a verdict); parallel to verdicts, keyed by tag
    servers?: Record<string, ServerCure>;
    // the stored treatments of no server in use, and rows this build cannot read
    stale_cures?: number;
  }

  // the answer of set_cure / clear_cure; denied is not of the backend: rpc.js refused the call
  // (the ACL of the session), as with ForceDetectReply
  export interface CureReply {
    state:
      | 'ok'
      | 'via_detour'
      | 'unknown'
      | 'invalid'
      | 'no_tls'
      | 'no_sni'
      | 'not_running'
      | 'denied';
  }

  // the answer of suggest_mask: the in-engine white-SNI probe, found with the name it found
  export interface SuggestMaskReply {
    state:
      | 'found'
      | 'none'
      | 'not_running'
      | 'canceled'
      | 'throttled'
      | 'running'
      | 'busy'
      | 'denied';
    sni?: string;
    tried?: number;
    retry_after?: number;
  }

  // the new write methods of the object podkop on ubus (write.ubus.podkop)
  export enum CureMethods {
    SET_CURE = 'set_cure',
    CLEAR_CURE = 'clear_cure',
    DROP_STALE_CURES = 'drop_stale_cures',
    SUGGEST_MASK = 'suggest_mask',
  }

  // the answer of a choice of a server of a rule (clash_api set_group_proxy): a refusal comes as an
  // answer too, with success false
  export interface ChoiceReply {
    success?: boolean;
    error?: string;
  }

  // the answer of the method force_detect; the verdict comes in a later detect
  export interface ForceDetectReply {
    state:
      | 'started'
      | 'queued'
      | 'running'
      | 'throttled'
      | 'unknown'
      | 'not_running'
      | 'canceled'
      // not of the backend: rpc.js was refused the call (getVerdicts.ts forceDetect)
      | 'denied';
    retry_after?: number;
  }

  export interface Outbound {
    code: string;
    displayName: string;
    // of the last test, in ms; 0 when it failed, and without one
    latency: number;
    // the last test; absent for a server that was never tested
    test?: ServerTest;
    type: string;
    selected: boolean;
    // the connections of some rule go through it: selected, or the choice of the selected URL test
    inUse: boolean;
    // the connections of this rule go through it: the end of the choices of its selector
    active?: boolean;
    // the choice of the URL test of a fallback of several servers whose turn has not come
    pick?: boolean;
    // the place of its tier in the order the rule takes them: 0 its servers, n its fallback n
    tier?: number;
    // false for what the selector does not offer (direct or block as a fallback): it cannot be chosen
    selectable?: boolean;
    // the row Directly of a rule
    directly?: boolean;
    // the loss its probes counted, as shown ("0.4%"), and the windows, for the title
    loss?: string;
    lossTitle?: string;
    lossPreliminary?: boolean;
    lossTone?: 'ok' | 'warn' | 'error';
    // a server of the balance of the rule or of its fallbacks, and the devices it carries
    balanced?: boolean;
    devices?: number;
    // merged from the detect report at render; the authoritative source is the report, not the tile
    hash?: string;
    via?: string;
    via_interface?: boolean;
    cure?: Cure;
  }

  // Where the connections of a rule go now. auto: by its URL test, from its servers (tier 0) or
  // from its fallback tier; manual: a server pinned on the dashboard; single: the one server of
  // a rule that has nothing to choose from.
  export interface OutboundRoute {
    mode: 'auto' | 'manual' | 'single';
    tier: number;
    code: string;
    displayName: string;
    latency: number;
    // how the URL test of the rule chooses, when not by the delay alone
    choice?: 'loss' | 'balance';
    // the servers of the balance, by name
    balance?: string[];
  }

  // what an outbound is, by the sections of the settings: a group of a rule (of its fallback row
  // from 1), a server of a source (its name there; none for a source of one server, through a
  // source), the URL test of the servers of a source rows go through
  export interface TagOf {
    rule?: string;
    fallback?: number;
    source?: string;
    server?: string;
    via?: string;
  }

  // the outbounds of a rule: its selector, the URL test of its servers, and the one of the servers
  // of its fallbacks when it chooses among them as one
  export interface RuleTags {
    name: string;
    selector: string;
    test?: string;
    pool?: string;
  }

  export interface Tags {
    rules?: Record<string, RuleTags>;
    outbounds?: Record<string, TagOf>;
  }

  export interface OutboundGroup {
    withTagSelect: boolean;
    // the section of the rule
    rule?: string;
    code: string;
    displayName: string;
    outbounds: Outbound[];
    // the names of the tiers, in the order the rule takes them; none without fallbacks
    tiers?: string[];
    route?: OutboundRoute;
  }

  // a "config section" block of format 2: a rule (tab Rules)
  export interface ConfigRule {
    '.name': string;
    '.type'?: 'section';
    label?: string;
    enabled?: string;
    community_lists?: string[];
    user_domain_list_type?: string;
    user_domains?: string[];
    user_domains_text?: string;
    user_subnet_list_type?: string;
    user_subnets?: string[];
    user_subnets_text?: string;
    local_domain_lists?: string[];
    remote_domain_lists?: string[];
    local_subnet_lists?: string[];
    remote_subnet_lists?: string[];
    fully_routed_ips?: string[];
    only_devices?: string[];
    mixed_proxy_enabled?: string;
    mixed_proxy_port?: string;
    // the login of the mixed proxy: both or none (validateMixedProxyLogin)
    mixed_proxy_username?: string;
    mixed_proxy_password?: string;
    resolve_real_ip_for_routing?: string;
  }

  // a "config source" block: where servers come from (tab Servers)
  export interface ConfigSource {
    '.name': string;
    '.type'?: 'source';
    type?: string;
    label?: string;
    url?: string;
    update_interval?: string;
    // what a subscription is asked with besides its address: the preset of the User-Agent
    // (none: podkop, happ, incy, sing-box, custom), the User-Agent of custom (one without a
    // preset is custom), and the extra headers (Name: value), a list or one line of an option
    user_agent_preset?: string;
    user_agent?: string;
    header?: string | string[];
    link?: string | string[];
    udp_over_tcp?: string;
    outbound_json?: string;
    interface?: string;
    routing_mark?: string;
    domain_resolver_enabled?: string;
    domain_resolver_dns_type?: string;
    domain_resolver_dns_server?: string;
    skip_downloads?: string;
    hello_cut?: string;
  }

  // a "config member" block: a row of the servers or of the fallbacks of a rule, in the
  // order of the file
  export interface ConfigMember {
    '.name': string;
    '.type'?: 'member';
    section?: string;
    role?: string;
    source?: string;
    include?: string | string[];
    exclude?: string | string[];
    protocols?: string | string[];
    via?: string;
  }

  // the "config settings" block, as far as the page reads it
  export interface ConfigSettings {
    dont_touch_dhcp?: string;
    bittorrent?: string;
  }

  // the rules, sources and rows of the settings
  export interface ConfigModel {
    rules: ConfigRule[];
    sources: ConfigSource[];
    members: ConfigMember[];
  }

  // a block of the file other than a source or a row: the settings or a rule
  export type ConfigSection = {
    '.name': string;
    '.type': 'settings' | 'section';
    yacd_secret_key?: string;
    label?: string;
    enabled?: string;
  };

  export interface MethodSuccessResponse<T> {
    success: true;
    data: T;
  }

  export interface MethodFailureResponse {
    success: false;
    error: string;
  }

  export type MethodResponse<T> =
    | MethodSuccessResponse<T>
    | MethodFailureResponse;

  // a DNS server of the list; providers are the provider's servers of its row
  export interface DnsCheckServer {
    type: 'udp' | 'doh' | 'dot' | 'provider';
    server: string;
    providers?: string[];
    status: 0 | 1;
    // the rcode of a server that replied without an answer (REFUSED, SERVFAIL), status 0
    refusal?: string;
    // how long an answer took that came late, status 1 (0.8.30 on)
    slow_ms?: number;
    // podkop left the server out: the port in its address is none (0.8.30 on)
    unusable?: 1;
  }

  // the name of a DNS server given by name: by is the place in bootstrap_servers of the server
  // whose reply is taken (-1: none answered), refusal its reply without an address
  export interface DnsCheckName {
    name: string;
    by: number;
    addresses?: string[];
    refusal?: string;
  }

  export interface DnsCheckResult {
    // the first server of the list, and whether any server of it answers
    dns_type: 'udp' | 'doh' | 'dot' | 'provider';
    dns_server: string;
    dns_status: 0 | 1;
    dns_mode?: string;
    dns_servers?: DnsCheckServer[];
    dns_on_router: 0 | 1;
    // whether every name of a DNS server has an address (1 with no name too); the servers
    // that look the names up, in the order they are asked (none when every DNS server is
    // given by address), and what was found of each name
    bootstrap_dns_status: 0 | 1;
    bootstrap_servers?: DnsCheckServer[];
    bootstrap_names?: DnsCheckName[];
    dhcp_config_status: 0 | 1;
    // the packages that commit the dhcp configuration as they run, podkop's take-over of
    // dnsmasq with it (absent from a backend before 0.8.27)
    dhcp_writers?: string[];
    // what the findings come to (checks/dnsState.ts), '' while podkop does not run; absent from a
    // backend before 0.8.30
    dns_state?: string;
  }

  export interface NftRulesCheckResult {
    table_exist: 0 | 1;
    rules_mangle_exist: 0 | 1;
    rules_mangle_counters: 0 | 1;
    rules_mangle_output_exist: 0 | 1;
    rules_mangle_output_counters: 0 | 1;
    rules_proxy_exist: 0 | 1;
    rules_proxy_counters: 0 | 1;
    rules_other_mark_exist: 0 | 1;
  }

  export interface SingBoxCheckResult {
    sing_box_installed: 0 | 1;
    sing_box_version_ok: 0 | 1;
    sing_box_service_exist: 0 | 1;
    sing_box_autostart_disabled: 0 | 1;
    sing_box_process_running: 0 | 1;
    sing_box_ports_listening: 0 | 1;
    // 0.8.30 on: podkop runs and sing-box does not (no rule has a server yet, say)
    sing_box_idle?: 1;
  }

  export interface FakeIPCheckResult {
    fakeip: boolean;
    IP: string;
  }

  // the lines of the log a reader has not seen, and the cursor to ask with next
  // what check_links tells of a link: whether the engine of the router takes it, and why not
  export interface LinkCheck {
    ok: boolean;
    error?: string;
    // 0.8.29 on: why not as a code of the notices with its arguments, and the name in the link
    code?: string;
    args?: string[];
    name?: string;
  }

  // what the router left out of the settings, or what is worth knowing of them (note: nothing was
  // lost by it), by its code (noticeTexts.ts). It stands for count things in one place: section, a
  // rule, a source or "settings", and field, its option (servers and fallbacks for the rows of a rule,
  // treatment for that of a server). names has the first few of them, rows their places from 1
  export interface NoticeItem {
    code: string;
    note?: boolean;
    section?: string;
    field?: string;
    names?: string[];
    rows?: number[];
    count: number;
    args?: string[];
  }

  // a list of a subscription downloaded to be shown (subscription_load)
  export interface PreviewServer {
    name: string;
    scheme: string;
    address?: string;
    link: string;
    reason?: string;
    notes?: string[];
    // the link was made by podkop from the provider's configuration (Xray or sing-box JSON)
    made?: boolean;
  }

  // a try of a download by one way: how far it came, how long, how much, and why it failed
  export interface Attempt {
    route: string;
    phase: 'connect' | 'tls' | 'wait' | 'body' | 'done' | 'failed' | 'canceled';
    ms: number;
    first_byte_ms?: number;
    bytes?: number;
    error?: string;
    code?: string;
    args?: string[];
  }

  // what a provider tells of a subscription with its list (the headers of the list)
  export interface ProviderInfo {
    title?: string;
    upload?: number;
    download?: number;
    total?: number;
    traffic?: boolean;
    expire?: string;
    refill?: string;
    update_hours?: number;
    support_url?: string;
    web_page_url?: string;
    announce?: string;
  }

  export interface SubscriptionPreview {
    route?: string;
    error?: string;
    error_code?: string;
    error_args?: string[];
    took_ms?: number;
    attempts?: Attempt[];
    provider?: ProviderInfo;
    servers: PreviewServer[];
    // the preset the list was asked as, the User-Agent sent ('' or none: podkop's own)
    preset?: string;
    agent?: string;
    // what the provider sent: '' or none a list of links, xray, sing-box; the number of the
    // Xray configurations
    format?: string;
    configs?: number;
  }

  // a download of a list for the page, under way or done (subscription_load_start, _state)
  // the tests of the outbounds of a global check that go on in the backend after its report
  // (outbound_check_state): each test's line while it waits and the line it has come to
  export interface OutboundCheck {
    id: string;
    left_ms: number;
    planned: boolean;
    done: boolean;
    pending: number;
    items?: { waiting: string; line: string }[];
    lines?: string[];
  }

  export interface LoadJob {
    id: string;
    state: 'running' | 'done' | 'failed' | 'canceled';
    elapsed_ms: number;
    attempts: Attempt[];
    preview?: SubscriptionPreview;
  }

  // which servers a row of a rule would take from a subscription (group_check)
  export interface GroupCheck {
    subscriptions: string[];
    include: string[];
    exclude: string[];
    protocols?: string[];
    // the addresses by the name of the source: one not saved yet has its address there only
    addresses?: Record<string, string>;
    // the User-Agent and the headers by the name of the source, as the page has them; one not
    // there is asked as the settings that run ask it
    requests?: Record<string, ListRequest>;
  }

  // what a subscription is asked with besides its address (validateRequestHeader.listRequest)
  export interface ListRequest {
    user_agent_preset?: string;
    user_agent?: string;
    headers?: string[];
  }

  // a line of the settings the backend leaves out of the request (0: the User-Agent)
  export interface RequestProblem {
    line: number;
    name?: string;
    code: string;
    args?: string[];
    text?: string;
  }

  export interface GroupPreview {
    chosen: string[];
    total: number;
    missing?: string[];
  }

  // what the backend knows of a subscription (subscription_status)
  export interface SubscriptionState {
    name: string;
    servers: number;
    usable: number;
    changed?: string;
    checked?: string;
    route?: string;
    error?: string;
    error_code?: string;
    error_args?: string[];
    attempted?: string;
    took_ms?: number;
    attempts?: Attempt[];
    next?: string;
    busy?: boolean;
    provider?: ProviderInfo;
    // the preset of the settings and the User-Agent it sends ('' or none: podkop's own), the
    // names of their headers (never the values), the lines left out of the request
    preset?: string;
    agent?: string;
    headers?: string[];
    request_problems?: RequestProblem[];
    // what the list in use came as (SubscriptionPreview.format, configs)
    format?: string;
    configs?: number;
    now?: string;
  }

  export interface FakeIPClientCheckResult {
    dns: boolean;
    connection: boolean;
    client?: string;
    address?: string;
  }

  // Why the DNS questions of this browser do not come to podkop (check_browser_dns, 0.8.30 on):
  // stopped (podkop does not run), idle (it runs, and sing-box in it does not), other_server (another
  // DNS server is asked), dropped and redirected (rule: the rule of the firewall that does it), router
  // (its DNS server does not pass them on), none (none came to the router), lost and unknown (the router
  // cannot tell why). device is who asked, the device of the browser or a DNS filter that asks for it;
  // server the DNS server it asked, absent when that is this router
  export interface BrowserDnsResult {
    dns: boolean;
    connection: boolean;
    reason?: string;
    device?: string;
    server?: string;
    rule?: string;
  }

  export interface GetStatus {
    enabled: number;
    status: string;
    // what the backend tells of itself (0.8.22 on; the backend of 0.8.21 answers the two above
    // only): whether it runs at all; whether sing-box runs and since when; what its last boot or
    // change of the settings came to and when (RFC 3339, UTC)
    backend?: boolean;
    running?: boolean;
    since?: string;
    // (code: 0.8.29 on, the word of the message, which may change)
    last?: LastResult;
    last_at?: string;
    // 0.8.25 on, while sing-box runs: where its cache file keeps what it saves when that is not
    // where the settings put it (engine r31 moves it to RAM when the file cannot be opened or
    // refuses a write, and runs without one when that fails too), or the settings' path when
    // that is in RAM (ram); absent while it is on flash where they put it
    cache?: GetStatusCache;
  }

  // the notices are of 0.8.29 on, absent when there is nothing to tell: 20 of them at most (notices_more
  // counts the things behind the others), left_out counts all that was left out or changed
  export interface LastResult {
    ok: boolean;
    code?: LastCode;
    message: string;
    notices?: NoticeItem[];
    notices_more?: number;
    left_out?: number;
  }

  export type LastCode =
    // ok; empty: no rule names a source with servers, nothing runs
    | 'started'
    | 'applied'
    | 'empty'
    // not ok, and yet the new settings run: something around sing-box (the firewall, the routing,
    // the DNS of the LAN) could not be set up. It is tried again by itself, and is applied then
    | 'incomplete'
    // the settings were refused: nothing runs, or what ran before goes on; returned: the new
    // configuration did not come up, the one before runs again
    | 'refused'
    | 'returned'
    // the start failed: tried again (retry_in_s of rules), or not by itself
    | 'retrying'
    | 'stuck';

  export interface GetStatusCache {
    moved?: string;
    reason?: string;
    unopened?: string;
    ram?: string;
  }

  // the answer of the method rules (api.RulesState of the backend): where the traffic of each rule
  // that is on goes now, and how many of its servers answered their last check. Nothing is tested
  // for it; times are ages in seconds, by the clock of the router
  export interface RulesReport {
    // get_status of the same moment; all there is when no backend runs
    status: GetStatus;
    // how often the servers of a rule in use are checked, and the age from which a result tells
    // nothing of now
    interval_s?: number;
    fresh_s?: number;
    // in how many seconds a start that failed is tried again (last.code retrying)
    retry_in_s?: number;
    // an interface is up with a default route; absent when netifd did not answer
    uplink?: boolean;
    // the source interfaces, as the settings name them, when the LAN is behind none of them: podkop gets
    // no traffic of it. Absent when it is, when that is not certain, and before 0.8.29
    sources_without_address?: string[];
    rules?: RuleState[];
    notices?: RuleNotice[];
    // nothing gets out: neither 1.1.1.1 and 8.8.8.8 nor a server takes a connection. Absent when it is
    // not so, and before 0.8.29
    line_out?: boolean;
    // what the tags named in the answer are (Tags.outbounds)
    tags?: Record<string, TagOf>;
  }

  // something to know of a source, by its section
  export interface RuleNotice {
    code: 'ssh_no_host_key';
    source: string;
  }

  // what the last check of a server or a fallback came to; old: longer ago than fresh_s
  export type RuleResult = 'answer' | 'silent' | 'old' | 'untested';

  // ServerTest is the last test of a server as the engine keeps it
  export interface ServerTest {
    // old: nobody tests it now and the test was longer ago than an interval, so it tells nothing of now
    result: 'answer' | 'silent' | 'old';
    // the last test passed with it, in ms, also when it is old; without it that test failed
    delay?: number;
    // how long ago that was, by the clock of the router
    age_s: number;
    // nobody tests this server now but the user and the open page
    at_rest?: boolean;
  }

  // what came of a test that was asked for: not_finished: the server has not answered yet and the test
  // goes on; not_tested: it tells nothing of the server, and nothing changed
  // (unknown: the settings were applied meanwhile, and the server is not there any more)
  export type TestResult =
    | 'passed'
    | 'failed'
    | 'not_finished'
    | 'not_tested'
    | 'unknown';

  export interface RuleState {
    // the section of the rule and its name
    rule: string;
    name: string;
    // none: no row of it names a filled source. What follows takes_nothing is there for servers
    exit: 'servers' | 'direct' | 'block' | 'none';
    takes_nothing?: 'no_list' | 'no_device';
    selector?: string;
    // no round tests the servers of the rule now, and the page has to have the one in use tested
    at_rest?: boolean;
    test_due?: boolean;
    state?:
      | 'answers'
      | 'fallback'
      | 'silent'
      // the server chosen by hand does not answer, and not every other is silent
      | 'pinned_silent'
      | 'no_servers'
      | 'old'
      | 'untested';
    now?: RuleNow;
    pinned?: boolean;
    // absent for a rule without a URL test (one server, no fallback): only the page checks it
    mode?: 'fastest' | 'loss' | 'balance';
    balance?: { tag: string; devices: number }[];
    servers?: RuleServers;
    fallbacks?: {
      kind: 'server' | 'servers' | 'pool' | 'direct' | 'block';
      servers?: RuleServers;
      result?: RuleResult;
      age_s?: number;
    }[];
    udp?: RuleUDP;
  }

  // what a rule goes through; tier: 0 a server of its own, n the nth of fallbacks
  export interface RuleNow {
    tag: string;
    kind: 'server' | 'direct' | 'block';
    tier: number;
    result?: RuleResult;
    delay?: number;
    age_s?: number;
  }

  export interface RuleServers {
    all: number;
    answer: number;
    silent: number;
    old: number;
    untested: number;
    age_s?: number;
  }

  // the UDP of a rule that does not go where its TCP does, or does not get through
  export interface RuleUDP {
    code: 'direct' | 'fallback' | 'refused' | 'lost' | 'failed';
    warning: boolean;
    cause?: 'tcp_only' | 'answering_tcp_only' | 'failed';
    server?: string;
    lost?: { server: string; through: string };
    quic_refused?: boolean;
  }

  export interface GetSingBoxStatus {
    running: number;
    enabled: number;
    status: string;
  }

  // the answer of the method stats of the backend's object on ubus
  // what the BitTorrent traffic of the LAN came to (btstats.Report of the backend)
  export interface BitTorrentCount {
    packets: number;
    bytes: number;
  }

  export type BitTorrentKind =
    | 'discovery'
    | 'utp'
    | 'tcp'
    | 'late'
    | 'checked'
    | 'incoming';

  export type BitTorrentWay =
    | 'relay'
    | 'past'
    | 'untouched'
    | 'rule'
    | 'checked'
    | 'blocked';

  export interface BitTorrentRow {
    kind: BitTorrentKind;
    way: BitTorrentWay;
    open: number;
    connections: number;
    received: BitTorrentCount;
    sent: BitTorrentCount;
  }

  export interface BitTorrentReport {
    // "" when BitTorrent goes as the other traffic
    mode: string;
    lan: boolean;
    rule?: string;
    since: number;
    read: number;
    counted: boolean;
    error?: string;
    rows: BitTorrentRow[];
    blocked: Array<{ kind: BitTorrentKind; dropped: BitTorrentCount }>;
    utp_to_tcp: BitTorrentCount;
    // packets the detector could not take: no room in a set for their device, socket, uTP socket
    // or peer; a source address that is not of the interface they came in on
    limits?: {
      devices?: number;
      sockets?: number;
      utp?: number;
      peers?: number;
      foreign?: number;
    };
    module?: Record<string, number>;
    // seconds since the statistics were reset (bittorrent_reset), absent when they were not
    reset_at?: number;
    // why BitTorrent goes as the other traffic although the settings ask otherwise: 'rule' (the
    // rule of "Through the servers of a rule", named in rule, is off, deleted or has no servers)
    problem?: string;
  }

  export interface Stats {
    running: boolean;
    // milliseconds of a clock of the backend
    at: number;
    up: number;
    down: number;
    connections: number;
    memory: number;
  }

  export interface GetSystemInfo {
    podkop_version: string;
    podkop_latest_version: string;
    luci_app_version: string;
    sing_box_version: string;
    // what the sing-box inside is: "sing-box 1.14.3, podkop-engine r15, slim (1d47804dc783)"
    engine?: string;
    openwrt_version: string;
    device_model: string;
  }

  // a test of one outbound (clash_api get_proxy_latency): a server with the first check URL and,
  // when that does not answer, the second; direct-out with all of them at once, their median
  export interface GetClashApiProxyLatency {
    result?: TestResult;
    // the server that was tested: of a selector, the one its connections go to now
    tag?: string;
    // the backend began a round of all the servers of the rule: their results come in half a minute
    round?: boolean;
    // passed; none when no URL answered
    delay?: number;
    message?: string;
    // the check URLs the delay is of
    urls?: string[];
    // the check URLs that did not answer
    silent?: string[];
  }

  // a test of a rule's group (clash_api get_group_latency): a round of its URL test, or each
  // server of a selector without one alone (0: no answer); {} while the URL test is in a round
  // of its own. Without a network no server is tested: not_tested, and what is known of them stays
  export type GetClashApiGroupLatency =
    | Record<string, number>
    | { result: 'not_tested'; message?: string };
}
