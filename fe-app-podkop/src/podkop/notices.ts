import {
  checkLinks,
  refusedItems,
  showSaveProblems,
  type RefusedItem,
  type SaveProblem,
} from './linkCheck';
import { noticeBlock, noticeText } from './noticeTexts';
import { sourceLabel, stagedChange } from './sources';
import type { Podkop } from './types';
import { unsavedRecords, type LocalUci } from './unsaved';
import { shownFields, showPane, type ShownField } from './windowSave';

// What the router left out of the settings, or has to say of them, stands where it is of: in the row of
// its source or rule, under its field in their windows and on the tab Settings. The apply bar
// (applyBar.ts) has their number and the list. The notices are of the settings applied last: what was
// changed since is not told of any more. The bar asks the router for them and for the changes that
// wait, and gives both here.

type Item = Podkop.NoticeItem;

// a map of LuCI (form.Map): the page, or a window
interface NoticeMap {
  root: HTMLElement;
  renderContents(...args: unknown[]): Promise<unknown>;
  // the fields changed since the window opened, and what the router said to those it was asked about
  pdkChanged?: Set<string>;
  pdkChecked?: Map<string, RefusedItem[]>;
  pdkAsked?: number;
}

let items: Item[] = [];
let staged: unknown[] = [];
let maps: NoticeMap[] = [];

// tellNotices takes the last result of the router, tellStaged the changes of podkop's settings that
// are saved and not applied (uci.changes)
export function tellNotices(last: Podkop.LastResult | null | undefined): void {
  items = Array.isArray(last?.notices) ? last.notices : [];
  drawAll();
}

export function tellStaged(records: unknown): void {
  staged = Array.isArray(records) ? records : [];
  drawAll();
}

// A map that is not in the document is still being drawn, and has its notices at the end of that, or is
// of a window closed since: LuCI has forgotten what its fields are then, and throws when asked.
function drawAll(): void {
  maps
    .filter(({ root }) => root?.isConnected)
    .forEach((map) => drawNotices(map));
}

// where a field of a notice is in the page: the field of the window that holds it, the column of the
// list of rules
const FIELDS: Record<string, string> = {
  servers: '_servers',
  fallbacks: '_fallbacks',
  remote_domain_lists: '_domain_links',
  local_domain_lists: '_domain_links',
  remote_subnet_lists: '_subnet_links',
  local_subnet_lists: '_subnet_links',
  dns_server: '_dns_servers',
};
const LISTS =
  /^(community_lists|user_(domains|subnets)(_text)?|(remote|local)_(domain|subnet)_lists|only_devices|fully_routed_ips)$/;
const ROWS = ['servers', 'fallbacks'];

const cellsOf = ({ code, field }: Item) =>
  // the column of a source, then that of a rule
  LISTS.test(field ?? '') || code === 'rule_no_list'
    ? ['_state', '_lists']
    : ['_state', '_rows'];

// stillTrue tells whether the settings a notice is of are those the page shows
function stillTrue({ section, field }: Item, records: unknown[]): boolean {
  if (!section) return true;
  const changed = records.some((record) => {
    const name = Array.isArray(record) ? record[1] : '';
    if (name === section) {
      return !field || stagedChange([record], section, [field]);
    }
    // a row of a rule is a section of its own; of a deleted one nobody knows the rule any more
    const row = uci.get('podkop', name) as Record<string, unknown> | null;
    return (
      ROWS.includes(field ?? '') &&
      (!row || (row['.type'] === 'member' && row.section === section))
    );
  });
  return !changed;
}

// a text of the settings or of the devices tells a value and not where it is: with its field in front
const inField = ({ section, code }: Item) =>
  section === 'settings' ||
  code === 'setting_replaced' ||
  code === 'devices_left_out';

// the texts for a row of the list, the first of them; what else there is stands in the window
const ROW_LINES = 2;

function rowBlock(notices: Item[]): HTMLElement | null {
  const lines = notices
    .map((item) => ({ text: noticeText(item), note: item.note }))
    .filter(({ text }) => text);
  if (!lines.length) return null;
  const more = lines.length - ROW_LINES;
  return noticeBlock(
    more > 0
      ? [
          ...lines.slice(0, ROW_LINES),
          { text: _('More in the window: %d').format(more), note: true },
        ]
      : lines,
  );
}

// the parts of the id of a field, cbid.<config>.<section>.<option>
const fieldId = (frame: HTMLElement) =>
  String(frame.getAttribute('data-field') ?? '').split('.');

// putUnder puts a block at the end of a field, beside its input
function putUnder(frame: HTMLElement, block: HTMLElement): void {
  const inner = Array.from(frame.children).find((child) =>
    child.matches('.cbi-value-field'),
  );
  (inner ?? frame).appendChild(block);
}

const isWindow = (map: NoticeMap) => !!map.pdkChanged;

// drawNotices puts the notices into a map as it is drawn now.
export function drawNotices(map: NoticeMap): void {
  const root = map.root;
  if (!root) return;
  root.querySelectorAll('.pdk-notices').forEach((node) => node.remove());
  root
    .querySelectorAll('.pdk-left')
    .forEach((cell) => cell.classList.remove('pdk-left'));
  const records = [...staged, ...unsavedRecords(uci as unknown as LocalUci)];
  const current = items.filter((item) => stillTrue(item, records));
  const left = new Map<string, Item[]>();
  current.forEach((item) => {
    const section = item.section ?? '';
    left.set(section, [...(left.get(section) ?? []), item]);
  });

  // the lists of the sources and the rules
  root.querySelectorAll<HTMLElement>('[data-sid]').forEach((row) => {
    const own = left.get(row.getAttribute('data-sid') ?? '');
    if (!own) return;
    row.querySelectorAll<HTMLElement>('[data-name]').forEach((cell) => {
      const name = cell.getAttribute('data-name') ?? '';
      const here = own.filter((item) => cellsOf(item).includes(name));
      const block = rowBlock(here);
      if (!block) return;
      cell.appendChild(block);
      // "Ready" is not true of a source with something left out (styles.ts)
      if (here.some(({ note }) => !note)) cell.classList.add('pdk-left');
    });
  });

  // the fields of a window, or of the settings
  const sections = new Set<string>();
  const placed = new Set<Item>();
  shownFields(map).forEach(({ frame, option, section }) => {
    sections.add(section);
    const name = option.option;
    const checked = map.pdkChecked?.get(name);
    const own = map.pdkChanged?.has(name)
      ? []
      : (left.get(section) ?? []).filter(
          (item) => (FIELDS[item.field ?? ''] ?? item.field) === name,
        );
    const lines = own
      // said by the router of the same text just now
      .filter((item) => !checked?.some(({ code }) => code === item.code))
      .map((item) => ({ text: noticeText(item), note: item.note }));
    own.forEach((item) => placed.add(item));
    if (checked?.length) {
      lines.unshift(
        ...checked.map((item) => ({
          text:
            noticeText(item) ||
            item.names.join(', ') + ': ' + (item.error || item.code),
          note: false,
        })),
        {
          text: _(
            'Save is possible all the same: what the router does not take is left out',
          ),
          note: true,
        },
      );
    }
    const shown = lines.filter(({ text }) => text);
    if (shown.length) putUnder(frame, noticeBlock(shown));
  });

  // what has no field of its own in the window stands at its top
  if (!isWindow(map)) return;
  const rest = [...sections].flatMap((section) =>
    (left.get(section) ?? []).filter(
      (item) =>
        !placed.has(item) &&
        !map.pdkChanged?.has(FIELDS[item.field ?? ''] ?? item.field ?? ''),
    ),
  );
  const lines = rest
    .map((item) => ({ text: noticeText(item), note: item.note }))
    .filter(({ text }) => text);
  if (lines.length) root.insertBefore(noticeBlock(lines), root.firstChild);
}

// the fields the router is asked about while the window is open
const ASKED = ['link', 'outbound_json'];

// askRouter asks it about what those fields hold now, and tells the answer under them.
export async function askRouter(map: NoticeMap): Promise<void> {
  const turn = (map.pdkAsked = (map.pdkAsked ?? 0) + 1);
  const checked = new Map<string, RefusedItem[]>();
  for (const { option, section } of shownFields(map)) {
    if (!ASKED.includes(option.option) || !option.isValid(section)) continue;
    const texts = [option.formvalue(section)]
      .flat()
      .map((text) => String(text ?? '').trim())
      .filter(Boolean);
    const answers = texts.length ? await checkLinks(texts) : null;
    if (!answers) continue;
    // an outbound JSON has no name of its own: it goes by that of its source
    const names =
      option.option === 'outbound_json'
        ? [
            sourceLabel({
              ...(uci.get('podkop', section) as object),
              '.name': section,
              type: 'json',
              outbound_json: texts[0],
            }),
          ]
        : [];
    checked.set(option.option, refusedItems(answers, names));
  }
  // changed again meanwhile: that is asked about already
  if (turn !== map.pdkAsked) return;
  map.pdkChecked = checked;
  drawNotices(map);
}

// noteChange is called with the element of a changed field: what was told of its old value goes
function noteChange(map: NoticeMap, target: HTMLElement): void {
  let frame = target.closest<HTMLElement>('[data-field]');
  let ask = false;
  while (frame) {
    const name = fieldId(frame)[3];
    map.pdkChanged?.add(name);
    ask ||= ASKED.includes(name) || name === 'type';
    frame =
      (frame.parentNode as HTMLElement | null)?.closest<HTMLElement>(
        '[data-field]',
      ) ?? null;
  }
  if (ask) {
    map.pdkChecked = undefined;
    void askRouter(map);
  }
  drawNotices(map);
}

// followNotices keeps the notices in a map: the page, or a window (window), where the router is asked
// about the links too. LuCI draws the contents of a map anew after every save of it.
export function followNotices(map: NoticeMap, window = false): void {
  maps = maps.filter(
    (known) => known !== map && !(isWindow(known) && !known.root?.isConnected),
  );
  maps.push(map);
  if (window) map.pdkChanged = new Set();
  const render = map.renderContents;
  let followed = false;
  map.renderContents = async function (this: NoticeMap, ...args: unknown[]) {
    const contents = await render.apply(map, args);
    if (window && !followed) {
      followed = true;
      map.root.addEventListener('widget-change', (event) =>
        noteChange(map, event.target as HTMLElement),
      );
      void askRouter(map);
    }
    drawNotices(map);
    return contents;
  };
}

// what was left out, as the apply bar keeps it with a result
export interface LeftOut {
  count: number;
  notices: Item[];
}

// leftOut is what a result says was left out or changed; undefined when nothing was
export function leftOut(
  last: Podkop.LastResult | null | undefined,
): LeftOut | undefined {
  const count = Number(last?.left_out) || 0;
  if (count <= 0) return undefined;
  const notices = Array.isArray(last?.notices) ? last.notices : [];
  return { count, notices: notices.filter(({ note }) => !note) };
}

// where a notice is in the page: the name of its source or rule, the title of its field, and what
// opens it there. The page knows them (podkop.js)
export interface NoticePlace {
  heading: string;
  field?: string;
  show?: () => void;
}
export type FindPlace = (section: string, field: string) => NoticePlace;

// leftProblems lists them by the places the page has them in (the settings are on many tabs: each
// has its own button), and tells how many things of count are not among them: the router names
// twenty at most, and a newer one may name some the page has no words for
export function leftProblems(
  { count, notices }: LeftOut,
  place: FindPlace,
): { problems: SaveProblem[]; more: number } {
  const problems = new Map<string, SaveProblem>();
  let more = count;
  notices.forEach((item) => {
    const text = noticeText(item);
    if (!text) return;
    more -= item.count;
    const section = item.section ?? '';
    const field = FIELDS[item.field ?? ''] ?? item.field ?? '';
    const at = place(section, field);
    const key = JSON.stringify([section, at.heading]);
    const problem = problems.get(key) ?? {
      heading: at.heading,
      lines: [],
      show: at.show,
    };
    problems.set(key, problem);
    problem.lines.push(
      inField(item) && at.field ? at.field + ': ' + text : text,
    );
  });
  return { problems: [...problems.values()], more: Math.max(more, 0) };
}

// showLeftOut is the list behind the number of the bar
export function showLeftOut(
  left: LeftOut,
  applied: boolean,
  place: FindPlace,
): void {
  const { problems, more } = leftProblems(left, place);
  showSaveProblems(
    _('Left out or changed'),
    applied
      ? _('podkop works without this part of the settings:')
      : _('The settings are not in use. Of them podkop could not take:'),
    problems,
    more ? _('More: %d. See Diagnostics → View logs').format(more) : undefined,
  );
}

// showField brings a field of a map to the front and into view
export function showField(map: NoticeMap | null, name: string): void {
  if (!map?.root) return;
  const found: ShownField | undefined = shownFields(map).find(
    ({ option }) => option.option === name,
  );
  if (!found) return;
  showPane(found.frame.closest<HTMLElement>('[data-tab-title]'));
  found.frame.scrollIntoView({ block: 'center' });
}
