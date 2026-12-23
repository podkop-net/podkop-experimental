// The Save of a window of LuCI (GridSection.handleModalSave) drops the reason why it did nothing: a
// field that does not pass its check, on whatever tab, and a router that does not take the save. The
// windows of the page (podkop.js, gridSection) are saved through saveWindow: the whole window is
// checked first, nothing is written while something is wrong, and what is wrong is told above the
// buttons, a line a field with its tab. The message follows the fields: it goes with the last wrong
// one.

// an option of a form of LuCI, as far as it is asked here
interface WindowOption {
  option: string;
  title?: string;
  isActive(section_id: string): boolean;
  isValid(section_id: string): boolean;
  getValidationError(section_id: string): string;
  formvalue(section_id: string): unknown;
  write(section_id: string, value: unknown): unknown;
  remove(section_id: string): unknown;
  stripTags(text: string): string;
}

// the map of a window (form.Map), with what is kept on it
export interface WindowMap {
  root: HTMLElement;
  checkDepends(): unknown;
  save(...args: unknown[]): Promise<unknown>;
  parse(): unknown;
  load(): unknown;
  renderContents(): unknown;
  // tells again what is wrong, when a message is there (set by followWindow)
  pdkRetell?: () => void;
}

export interface WindowProblem {
  // the tab of the field, none in a window without tabs
  pane: HTMLElement | null;
  title: string;
  error: string;
}

// the message, with the text it shows and whether it is the error of the save itself
type Note = HTMLElement & { pdkText?: string; pdkFailed?: boolean };

const NOTE = '.pdk-window-problems';

// the changes of the fields LuCI and the browser tell, and how long after the last one they are
// checked again: LuCI checks a field in the same event, some of them after the listeners here
const FIELD_EVENTS = [
  'widget-change',
  'validation-failure',
  'validation-success',
  'input',
  'keyup',
];
const RETELL_MS = 50;

const paneName = (pane: HTMLElement | null) =>
  pane?.getAttribute('data-tab-title') ?? '';

// a field of a window (or of a tab of the page) that is shown now, on whatever tab
export interface ShownField {
  frame: HTMLElement;
  option: WindowOption;
  section: string;
}

export function shownFields(map: Pick<WindowMap, 'root'>): ShownField[] {
  const fields: ShownField[] = [];
  map.root.querySelectorAll<HTMLElement>('[data-field]').forEach((frame) => {
    const option = L.dom.findClassInstance<WindowOption>(frame);
    // cbid.<config>.<section>.<option>
    const [, , section, name] = String(
      frame.getAttribute('data-field') ?? '',
    ).split('.');
    if (
      option &&
      typeof option.isActive === 'function' &&
      option.option === name &&
      option.isActive(section)
    ) {
      fields.push({ frame, option, section });
    }
  });
  return fields;
}

// refusedText is the input with a text typed into a list field and refused by it, which LuCI throws
// away at a Save.
function refusedText(frame: HTMLElement): HTMLInputElement | undefined {
  return Array.from(
    frame.querySelectorAll<HTMLInputElement>('input.cbi-input-invalid'),
  ).find(
    (input) => input.value.trim() && input.closest('[data-field]') === frame,
  );
}

// windowProblems lists the fields shown now that do not pass their check, on every tab.
export function windowProblems(map: WindowMap): WindowProblem[] {
  const problems: WindowProblem[] = [];
  shownFields(map).forEach(({ frame, option, section }) => {
    let error: string;
    if (!option.isValid(section)) {
      error = option.getValidationError(section);
    } else {
      const typed = refusedText(frame);
      if (!typed) return;
      error = _('“%s” is not added: %s').format(
        typed.value.trim(),
        typed.getAttribute('data-tooltip') ?? '',
      );
    }
    problems.push({
      pane: frame.closest<HTMLElement>('[data-tab-title]'),
      title:
        option.stripTags(String(option.title ?? '')).trim() || option.option,
      error,
    });
  });
  return problems;
}

// showPane brings a tab of a window to the front, as a click on it does: LuCI keeps the panes
// ([data-tab]) in a group, and their menu before it.
export function showPane(pane: HTMLElement | null): void {
  const menu = pane?.parentNode
    ? (pane.parentNode as HTMLElement).previousElementSibling
    : null;
  menu
    ?.querySelector<HTMLElement>(
      '[data-tab="' + pane?.getAttribute('data-tab') + '"] > a',
    )
    ?.click();
}

// tellWindow shows what is wrong in the window above its buttons, or takes the message away when
// nothing is. reveal: Save was pressed, so a tab with a wrong field comes to the front and the buttons
// into view. failure: the error of the save itself, told when every field is right. Tells whether
// there is anything to say.
export function tellWindow(
  map: WindowMap,
  reveal: boolean,
  failure?: unknown,
): boolean {
  const modal = map.root.closest('.modal');
  const buttons = modal?.querySelector('.button-row');
  if (!modal || !buttons?.parentNode) return false;

  const problems = windowProblems(map);
  const lines = problems.map(
    ({ pane, title, error }) =>
      (pane ? paneName(pane) + ', ' : '') + title + ': ' + error,
  );
  const failed = !lines.length && !!failure;
  if (failed) {
    lines.push(String((failure as { message?: string }).message || failure));
  }

  // the message is an alert, read out whenever it is put in: the same text stays as it is, unless
  // Save was pressed again
  const text = lines.join('\n');
  const shown = modal.querySelector<Note>(NOTE);
  const same = !!shown && !reveal && shown.pdkText === text;
  if (shown && !same) shown.remove();
  if (!lines.length) return false;

  if (reveal && problems.length) {
    const front = modal.querySelector(
      '[data-tab-title][data-tab-active="true"]',
    );
    if (!problems.some(({ pane }) => !pane || pane === front)) {
      showPane(problems[0].pane);
    }
  }
  if (same) return true;

  const note: Note = E(
    'div',
    { class: 'alert-message warning pdk-window-problems', role: 'alert' },
    [
      E('strong', {}, [_('Not saved')]),
      ...lines.map((line) => E('div', {}, [line])),
    ],
  );
  note.pdkText = text;
  note.pdkFailed = failed;
  buttons.parentNode.insertBefore(note, buttons);
  // the buttons, not the message: on a phone Save would be below the screen
  if (reveal) buttons.scrollIntoView({ block: 'nearest' });
  return true;
}

// followWindow keeps the message in step with the fields once it was shown. The error of a save
// itself stays until the next Save.
function followWindow(map: WindowMap): void {
  if (map.pdkRetell) return;
  const retell = () => {
    const shown = map.root.closest('.modal')?.querySelector<Note>(NOTE);
    if (shown && !shown.pdkFailed) tellWindow(map, false);
  };
  map.pdkRetell = retell;
  let timer: ReturnType<typeof setTimeout> | undefined;
  FIELD_EVENTS.forEach((name) =>
    map.root.addEventListener(name, () => {
      clearTimeout(timer);
      timer = setTimeout(retell, RETELL_MS);
    }),
  );
}

// saveWindow is the Save of a window: its fields are checked, and with every one right save() runs,
// the Save of LuCI, whose map tells here what it came to. The window stays open with a message
// otherwise.
export async function saveWindow(
  map: WindowMap,
  save: () => unknown,
): Promise<void> {
  map.checkDepends();
  followWindow(map);
  if (tellWindow(map, true)) return;

  let failure: unknown = null;
  const own = map.save;
  map.save = function (this: WindowMap, ...args: unknown[]) {
    map.save = own;
    return own.apply(this, args).catch((error: unknown) => {
      failure = error || new Error(_('The router did not answer'));
      return Promise.reject(error);
    });
  };
  try {
    await save();
  } finally {
    map.save = own;
  }
  if (failure) tellWindow(map, true, failure);
}

// redrawWindow draws the window again after a change of its settings (a row of a table added or
// deleted), as LuCI does with a save. Here nothing goes to the router: the fields are put into the
// settings the page holds (uci.js), those that do not pass their check too, so that a wrong choice is
// still there to be mended, and only the Save of the window sends them. A Dismiss drops them
// (dropUnsaved).
export async function redrawWindow(
  map: WindowMap,
  change: () => unknown,
): Promise<void> {
  map.checkDepends();
  const fields = shownFields(map);
  try {
    await map.parse();
  } catch {
    // a refused field stops the parse, not the others: it is held below
  }
  fields.forEach(({ option, section }) => {
    if (option.isValid(section)) return;
    const value = option.formvalue(section);
    if (value == null || String(value) === '') option.remove(section);
    else option.write(section, value);
  });
  const typed = fields.flatMap(({ frame }) => {
    const text = refusedText(frame)?.value;
    return text ? [{ field: frame.getAttribute('data-field'), text }] : [];
  });

  change();
  await map.load();
  await map.renderContents();

  typed.forEach(({ field, text }) => {
    const input = map.root.querySelector<HTMLInputElement>(
      `[data-field="${field}"] .add-item input[type="text"]`,
    );
    if (!input) return;
    input.value = text;
    // LuCI checks a text as it is typed
    input.dispatchEvent(new Event('keyup', { bubbles: true }));
  });
  map.pdkRetell?.();
}
