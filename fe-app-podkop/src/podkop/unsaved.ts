// The settings LuCI's uci.js holds in the page: what a form wrote and no save sent to the router yet. A
// window writes there while its rows are added and deleted, and at a Save the router did not take.

const CONFIG = 'podkop';

type Sections = Record<string, Record<string, unknown> | boolean>;

// uci.js, as far as it is used here
export interface LocalUci {
  state: {
    creates: Record<string, Sections>;
    changes: Record<string, Sections>;
    deletes: Record<string, Sections>;
    reorder: Record<string, boolean>;
  };
  sections(config: string): { '.name': string }[];
  get(config: string, section: string): Record<string, unknown> | null;
  unload(config: string): void;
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
  const part = (of: keyof LocalUci['state']) =>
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

// dropUnsaved forgets it: the next load asks the router for the settings again. (uci.unload keeps the
// mark of a new order.)
export function dropUnsaved(uci: LocalUci): void {
  uci.unload(CONFIG);
  delete uci.state.reorder[CONFIG];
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
