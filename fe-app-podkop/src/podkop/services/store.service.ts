import { Podkop } from '../types';
import { initialDiagnosticStore } from '../tabs/diagnostic/diagnostic.store';
import type { RulesShown } from '../tabs/dashboard/helpers/rulesWatch';

function jsonStableStringify<T, V>(obj: T): string {
  return JSON.stringify(obj, (_, value) => {
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      return Object.keys(value)
        .sort()
        .reduce(
          (acc, key) => {
            acc[key] = value[key];
            return acc;
          },
          {} as Record<string, V>,
        );
    }
    return value;
  });
}

function jsonEqual<A, B>(a: A, b: B): boolean {
  try {
    return jsonStableStringify(a) === jsonStableStringify(b);
  } catch {
    return false;
  }
}

type Listener<T> = (next: T, prev: T, diff: Partial<T>) => void;

// eslint-disable-next-line
class StoreService<T extends Record<string, any>> {
  private value: T;
  private readonly initial: T;
  private listeners = new Set<Listener<T>>();
  private lastHash = '';

  constructor(initial: T) {
    this.value = initial;
    this.initial = structuredClone(initial);
    this.lastHash = jsonStableStringify(initial);
  }

  get(): T {
    return this.value;
  }

  set(next: Partial<T>): void {
    const prev = this.value;
    const merged = { ...prev, ...next };

    if (jsonEqual(prev, merged)) return;

    this.value = merged;
    this.lastHash = jsonStableStringify(merged);

    const diff: Partial<T> = {};
    for (const key in merged) {
      if (!jsonEqual(merged[key], prev[key])) diff[key] = merged[key];
    }

    this.listeners.forEach((cb) => cb(this.value, prev, diff));
  }

  reset<K extends keyof T>(keys?: K[]): void {
    const prev = this.value;
    const next = structuredClone(this.value);

    if (keys && keys.length > 0) {
      keys.forEach((key) => {
        next[key] = structuredClone(this.initial[key]);
      });
    } else {
      Object.assign(next, structuredClone(this.initial));
    }

    if (jsonEqual(prev, next)) return;

    this.value = next;
    this.lastHash = jsonStableStringify(next);

    const diff: Partial<T> = {};
    for (const key in next) {
      if (!jsonEqual(next[key], prev[key])) diff[key] = next[key];
    }

    this.listeners.forEach((cb) => cb(this.value, prev, diff));
  }

  subscribe(cb: Listener<T>): () => void {
    this.listeners.add(cb);
    cb(this.value, this.value, {});
    return () => this.listeners.delete(cb);
  }

  unsubscribe(cb: Listener<T>): void {
    this.listeners.delete(cb);
  }

  patch<K extends keyof T>(key: K, value: T[K]): void {
    this.set({ [key]: value } as unknown as Partial<T>);
  }

  getKey<K extends keyof T>(key: K): T[K] {
    return this.value[key];
  }

  subscribeKey<K extends keyof T>(
    key: K,
    cb: (value: T[K]) => void,
  ): () => void {
    let prev = this.value[key];
    const wrapper: Listener<T> = (val) => {
      if (!jsonEqual(val[key], prev)) {
        prev = val[key];
        cb(val[key]);
      }
    };
    this.listeners.add(wrapper);
    return () => this.listeners.delete(wrapper);
  }
}

export interface IDiagnosticsChecksItem {
  state: 'error' | 'warning' | 'success';
  key: string;
  value: string;
  // the servers of a URL test, the fastest first; a delay of 0 is a server that does not answer
  servers?: { name: string; delay: number }[];
}

export interface IDiagnosticsChecksStoreItem {
  order: number;
  code: string;
  title: string;
  description: string;
  state: 'loading' | 'warning' | 'success' | 'error' | 'skipped';
  items: Array<IDiagnosticsChecksItem>;
}

// The detector of the dashboard, as the last detect told it. No age and no why: a change here
// rebuilds the grid of the servers, and those two change with every answer.
export interface IDetectWidget {
  verdicts: Record<string, Podkop.Verdict>;
  // the stable identity, via and stored cure of each live server, from the detect report
  servers: Record<string, Podkop.ServerCure>;
  // the stored treatments of no server in use (detect report stale_cures)
  staleCures: number;
  // the servers a check was asked of and the backend does not yet tell (their time, in ms)
  requested: Record<string, number>;
  probing: string;
  queued: string[];
  noprobe: string[];
  // the servers of the check of a whole section that runs; found is how many tiles its press found
  // when the queue of the backend took only the first of them
  batch: { section: string; tags: string[]; found?: number } | null;
}

export interface StoreType {
  tabService: {
    current: string;
    all: string[];
  };
  // the state of the rules, as the last answer of the backend told it (helpers/rulesWatch.ts of the
  // dashboard); no answer before the first
  rulesWidget: RulesShown;
  // the rules whose servers are unfolded, by their sections
  openRules: string[];
  // the traffic now, bytes a second; none before the second answer or while podkop does not run
  ratesWidget: { rates?: { up: number; down: number } };
  servicesInfoWidget: {
    loading: boolean;
    failed: boolean;
    data: { singbox: number; podkop: number; cache?: Podkop.GetStatusCache };
  };
  sectionsWidget: {
    loading: boolean;
    failed: boolean;
    data: Podkop.OutboundGroup[];
    latencyFetching: boolean;
  };
  // the result of the last "Test latency" of each server, by its tag, in ms; 0 = no answer. Shown
  // beside the median of the tile until the next test or a reload: the group chooses by the median,
  // which a one-off test leaves alone
  latencyNow: Record<string, number>;
  detectWidget: IDetectWidget;
  // what the BitTorrent traffic of the LAN came to (the method bittorrent of the backend); data
  // undefined while it was not read
  bitTorrentWidget: {
    loading: boolean;
    failed: boolean;
    data?: Podkop.BitTorrentReport;
  };
  diagnosticsRunAction: {
    loading: boolean;
  };
  diagnosticsChecks: Array<IDiagnosticsChecksStoreItem>;
  diagnosticsActions: {
    restart: { loading: boolean };
    start: { loading: boolean };
    stop: { loading: boolean };
    enable: { loading: boolean };
    disable: { loading: boolean };
    globalCheck: { loading: boolean };
    viewLogs: { loading: boolean };
    showSingBoxConfig: { loading: boolean };
  };
  // the traffic, connections and memory of podkop; none while it does not run
  diagnosticsStats: { stats?: Podkop.Stats };
  diagnosticsSystemInfo: {
    loading: boolean;
    podkop_version: string;
    podkop_latest_version: string;
    luci_app_version: string;
    sing_box_version: string;
    openwrt_version: string;
    device_model: string;
  };
}

const initialStore: StoreType = {
  tabService: {
    current: '',
    all: [],
  },
  rulesWidget: { failed: false, at: 0 },
  openRules: [],
  ratesWidget: {},
  servicesInfoWidget: {
    loading: true,
    failed: false,
    data: { singbox: 0, podkop: 0 },
  },
  sectionsWidget: {
    loading: true,
    failed: false,
    latencyFetching: false,
    data: [],
  },
  latencyNow: {},
  bitTorrentWidget: {
    loading: true,
    failed: false,
  },
  detectWidget: {
    verdicts: {},
    servers: {},
    staleCures: 0,
    requested: {},
    probing: '',
    queued: [],
    noprobe: [],
    batch: null,
  },
  ...initialDiagnosticStore,
};

export const store = new StoreService<StoreType>(initialStore);
