// The settings LuCI's uci.js holds in the page: what a form wrote and no save sent to the router yet. A
// window writes there while its rows are added and deleted, and at a Save the router did not take.

const CONFIG = 'podkop';

type Sections = Record<string, Record<string, unknown> | boolean>;

// uci.js, as far as it is used here
export interface LocalUci {
  state: {
    values: Record<string, unknown>;
    creates: Record<string, Sections>;
    changes: Record<string, Sections>;
    deletes: Record<string, Sections>;
    reorder: Record<string, boolean>;
  };
  sections(config: string): { '.name': string }[];
  get(config: string, section: string): Record<string, unknown> | null;
  unload(config: string): void;
  callLoad(config: string): Promise<Record<string, unknown> | null>;
  save(): Promise<unknown>;
  pdkOrder?: boolean;
}

// hasUnsaved tells whether something of podkop's settings is written in the page only.
export function hasUnsaved(uci: LocalUci): boolean {
  const { creates, changes, deletes, reorder } = uci.state;
  return (
    !!reorder[CONFIG] ||
    [creates, changes, deletes].some(
      (part) => Object.keys(part[CONFIG] ?? {}).length > 0,
    )
  );
}

// unsavedRecords is what the page only holds, as records of uci.changes() (sources.ts, stagedChange).
export function unsavedRecords(uci: LocalUci): unknown[] {
  const part = (of: 'creates' | 'changes' | 'deletes') =>
    Object.entries((uci.state?.[of]?.[CONFIG] as Sections) ?? {});
  const options = (operation: string, [section, held]: [string, unknown]) =>
    held && typeof held === 'object'
      ? Object.keys(held).map((option) =>
          operation === 'set'
            ? [operation, section, option, '']
            : [operation, section, option],
        )
      : [[operation, section]];
  return [
    ...part('creates').map(([section]) => ['add', section]),
    ...part('changes').flatMap((entry) => options('set', entry)),
    ...part('deletes').flatMap((entry) => options('remove', entry)),
  ];
}

// heldSettings is a copy of the settings as the page holds them, taken when a window opens: uci.js puts
// the changes of a section into its own copy as soon as the section is read as a whole.
export const heldSettings = (uci: LocalUci): unknown =>
  JSON.parse(JSON.stringify(uci.state.values[CONFIG] ?? null));

// dropUnsaved forgets what the page only holds: the settings are again those of before (heldSettings),
// at once. Without them the page has no rule to open and saves nothing, and to load them anew instead
// is to be without them for as long as the router needs, or until the page is opened again when it does
// not answer: uci.js keeps a load that failed. The router is asked all the same, as it may have taken a
// Save whose answer was lost. Tells whether its settings are in the page now.
export async function dropUnsaved(
  uci: LocalUci,
  before: unknown,
): Promise<boolean> {
  // (a Save the router took, and did not answer the load after it, leaves the page without them)
  if (!before || (uci.state.values[CONFIG] && !hasUnsaved(uci))) return false;
  uci.unload(CONFIG);
  // which keeps the mark of a new order
  delete uci.state.reorder[CONFIG];
  uci.state.values[CONFIG] = before;
  let now: Record<string, unknown> | null;
  try {
    now = await uci.callLoad(CONFIG);
  } catch {
    return false;
  }
  // the next window may have changes already, or its Save has loaded them meanwhile
  if (!now || uci.state.values[CONFIG] !== before || hasUnsaved(uci)) {
    return false;
  }
  uci.state.values[CONFIG] = now;
  document.dispatchEvent(new CustomEvent('uci-loaded'));
  return true;
}

// keepOrder makes a save keep a new order of the sections when something is deleted in the same save.
// LuCI leaves the order out then ("skip deletes within re-orders", uci.reorderSections), without a word:
// rows dragged in a window with a field emptied beside them were back in their old order. The order goes
// in a save of its own after the first. A section made in the page has its name from the router only
// after that, in the object uci.js holds it by.
export function keepOrder(uci: LocalUci): void {
  if (uci.pdkOrder) return;
  uci.pdkOrder = true;
  const save = uci.save;
  uci.save = async function (this: LocalUci) {
    const { reorder, deletes, creates } = uci.state;
    if (!reorder[CONFIG] || !deletes[CONFIG]) return save.call(uci);
    const made = (creates[CONFIG] ?? {}) as Record<string, { '.name': string }>;
    const order = uci
      .sections(CONFIG)
      .map((section) => made[section['.name']] ?? section);
    await save.call(uci);
    order.forEach((section, index) => {
      const saved = uci.get(CONFIG, section['.name']);
      if (saved) saved['.index'] = index;
    });
    uci.state.reorder[CONFIG] = true;
    return save.call(uci);
  };
}
