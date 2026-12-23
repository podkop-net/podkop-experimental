import type { Podkop } from '../../types';

// The settings as the router has them. uci.js reads them once, when the page is opened, and another page
// may apply others since: then they are read again, beside uci.js and only to show what runs. They are not
// put into uci.js: the fields of the page were filled from its copy, and LuCI finds what a Save has to
// write by comparing the two (an option another page had set would be deleted for a field hidden here).

type Section = Record<string, unknown> & { '.type': string; '.index'?: number };
type Sections = Record<string, Section>;

interface LoadedUci {
  state: { values: Record<string, unknown> };
  callLoad(config: string): Promise<Sections | null>;
}
const loaded = () => uci as unknown as LoadedUci;

let newer: Sections | undefined;
// the copy of uci.js they are newer than: when it loads its own again, that is the newest
let newerThan: unknown;
// when the apply was (GetStatus.last_at) they were read after
let readAfter: string | undefined;

const held = (): Sections | undefined =>
  newer && loaded().state.values.podkop === newerThan ? newer : undefined;

// followSettings reads the settings again when the router tells of an apply they were not read after.
// Tells whether they were read.
export async function followSettings(applied?: string): Promise<boolean> {
  if (!applied || applied === readAfter) return false;
  try {
    const before = loaded().state.values.podkop;
    const values = await loaded().callLoad('podkop');
    if (!before || !values || !Object.keys(values).length) return false;
    [newer, newerThan, readAfter] = [values, before, applied];
    return true;
  } catch {
    // the next answer of the router asks again
    return false;
  }
}

export function sectionsNow(): Section[] {
  const now = held();
  return now
    ? Object.values(now).sort((a, b) => (a['.index'] ?? 0) - (b['.index'] ?? 0))
    : (uci.sections('podkop') as unknown as Section[]);
}

export function settingsNow(): Podkop.ConfigSettings {
  return (held()?.settings ??
    uci.get('podkop', 'settings') ??
    {}) as Podkop.ConfigSettings;
}
