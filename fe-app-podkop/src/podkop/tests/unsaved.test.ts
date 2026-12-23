import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  dropUnsaved,
  hasUnsaved,
  heldSettings,
  keepOrder,
  unsavedRecords,
  type LocalUci,
} from '../unsaved';

// What the page holds and the router does not have yet (unsaved.ts), against a uci.js as far as it goes
// here: its saves write what they send into calls, it leaves the order out beside a deletion, as LuCI's
// reorderSections does, and it has no settings from an unload to the next answer of the router.

type Section = Record<string, unknown> & { '.name': string };

class RouterUci {
  router: Section[];
  calls: string[] = [];
  // the router does not answer while this is set
  silent = false;
  state: LocalUci['state'] = {
    values: {},
    creates: {},
    changes: {},
    deletes: {},
    reorder: {},
  };
  constructor(...names: string[]) {
    this.router = names.map((name) => ({ '.name': name }));
    this.load();
  }

  get values() {
    return (this.state.values.podkop ?? {}) as Record<string, Section>;
  }

  asked() {
    return Object.fromEntries(
      this.router.map((section, index) => [
        section['.name'],
        { ...section, '.index': index },
      ]),
    );
  }

  load() {
    this.state.values.podkop = this.asked();
  }

  async callLoad() {
    if (this.silent) throw new Error('no answer');
    return this.asked();
  }

  made() {
    return (this.state.creates.podkop ?? {}) as Record<string, Section>;
  }

  get(_config: string, name: string) {
    return this.made()[name] ?? this.values[name] ?? null;
  }

  sections() {
    const gone = this.state.deletes.podkop ?? {};
    return [
      ...Object.values(this.values).filter(
        (section) => gone[section['.name']] !== true,
      ),
      ...Object.values(this.made()),
    ]
      .map((section) => ({ ...section }))
      .sort((a, b) => Number(a['.index']) - Number(b['.index']));
  }

  add(name: string) {
    this.state.creates.podkop = {
      ...this.made(),
      [name]: { '.name': name, '.index': 1000 },
    };
  }

  move(name: string, before: string) {
    const order = this.sections()
      .map((section) => section['.name'])
      .filter((other) => other !== name);
    order.splice(order.indexOf(before), 0, name);
    order.forEach((other, index) => {
      const section = this.get('podkop', other);
      if (section) section['.index'] = index;
    });
    this.state.reorder.podkop = true;
  }

  unload() {
    delete this.state.values.podkop;
    delete this.state.creates.podkop;
    delete this.state.changes.podkop;
    delete this.state.deletes.podkop;
  }

  async save() {
    const deletes = this.state.deletes.podkop;
    Object.entries(deletes ?? {}).forEach(([name, what]) => {
      this.calls.push('delete ' + name);
      if (what === true)
        this.router = this.router.filter((other) => other['.name'] !== name);
    });
    const made = Object.values(this.made());
    made.forEach((section, index) => {
      section['.name'] = 'cfg' + index;
      this.router.push({ '.name': section['.name'] });
      this.calls.push('add');
    });
    if (this.state.reorder.podkop && !deletes) {
      const order = [...made, ...Object.values(this.values)]
        .sort((a, b) => Number(a['.index']) - Number(b['.index']))
        .map((section) => section['.name']);
      this.calls.push('order ' + order.join(' '));
      this.router = order.map((name) => ({ '.name': name }));
    }
    this.state.reorder = {};
    this.unload();
    this.load();
  }

  names() {
    return this.router.map((section) => section['.name']).join(' ');
  }
}

const local = (uci: RouterUci) => uci as unknown as LocalUci;

describe('what the page holds unsaved', () => {
  it('is any section made, changed, deleted or moved', () => {
    const uci = new RouterUci('a', 'b');
    expect(hasUnsaved(local(uci))).toBe(false);
    // what uci.js leaves behind when the last one is taken back
    uci.state.creates.podkop = {};
    expect(hasUnsaved(local(uci))).toBe(false);
    uci.state.changes.podkop = { a: { label: 'x' } };
    expect(hasUnsaved(local(uci))).toBe(true);
    uci.unload();
    uci.move('b', 'a');
    expect(hasUnsaved(local(uci))).toBe(true);
  });
});

// a window that is dismissed: what it wrote into the page goes, and the page is never without settings
describe('dropUnsaved', () => {
  const loaded = vi.fn();

  beforeEach(() => {
    loaded.mockClear();
    vi.stubGlobal('document', { dispatchEvent: loaded });
  });

  const opened = () => {
    const uci = new RouterUci('a', 'b');
    const before = heldSettings(local(uci));
    // rows of a window moved, one added, one deleted, and one read as a whole after a change
    uci.add('new1');
    uci.move('b', 'a');
    uci.state.deletes.podkop = { a: true };
    uci.state.changes.podkop = { b: { label: 'x' } };
    Object.assign(uci.get('podkop', 'b') as object, { label: 'x' });
    return { uci, before };
  };
  const names = (uci: RouterUci) =>
    uci.sections().map((section) => [section['.name'], section.label]);
  const WAS = [
    ['a', undefined],
    ['b', undefined],
  ];

  it('has the settings of before at once, then those of the router', async () => {
    const { uci, before } = opened();
    // a Save of the window the router took, and whose answer was lost
    uci.router[1].label = 'taken';
    const asked = dropUnsaved(local(uci), before);
    expect(hasUnsaved(local(uci))).toBe(false);
    expect(names(uci)).toEqual(WAS);
    expect(await asked).toBe(true);
    expect(names(uci)).toEqual([WAS[0], ['b', 'taken']]);
    expect(loaded).toHaveBeenCalledOnce();
  });

  it('keeps those of before when the router does not answer', async () => {
    const { uci, before } = opened();
    uci.silent = true;
    expect(await dropUnsaved(local(uci), before)).toBe(false);
    expect(hasUnsaved(local(uci))).toBe(false);
    expect(names(uci)).toEqual(WAS);
    expect(loaded).not.toHaveBeenCalled();
  });

  it('has them after a Save whose load was not answered', async () => {
    const { uci, before } = opened();
    uci.state.reorder = {};
    uci.unload();
    expect(hasUnsaved(local(uci))).toBe(false);
    uci.silent = true;
    await dropUnsaved(local(uci), before);
    expect(names(uci)).toEqual(WAS);
  });

  it('leaves alone what the next window has already', async () => {
    const { uci, before } = opened();
    uci.router[1].label = 'taken';
    const asked = dropUnsaved(local(uci), before);
    uci.state.changes.podkop = { a: { label: 'next' } };
    expect(await asked).toBe(false);
    expect(uci.state.changes.podkop).toEqual({ a: { label: 'next' } });
    expect(names(uci)).toEqual(WAS);
  });

  it('asks nothing of the router with nothing to forget', async () => {
    const uci = new RouterUci('a');
    const ask = vi.spyOn(uci, 'callLoad');
    expect(await dropUnsaved(local(uci), heldSettings(local(uci)))).toBe(false);
    expect(ask).not.toHaveBeenCalled();
  });
});

describe('keepOrder', () => {
  // a rule put above another one, a row added and one deleted, all in one Save
  const change = (uci: RouterUci) => {
    uci.add('new1');
    uci.move('new1', 'a');
    uci.state.deletes.podkop = { b: true };
  };

  it('saves a new order beside a deletion, which LuCI alone loses', async () => {
    const alone = new RouterUci('a', 'b', 'c');
    change(alone);
    await alone.save();
    expect(alone.names()).toBe('a c cfg0');

    const uci = new RouterUci('a', 'b', 'c');
    keepOrder(local(uci));
    change(uci);
    await uci.save();
    expect(uci.names()).toBe('cfg0 a c');
    expect(uci.calls).toEqual(['delete b', 'add', 'order cfg0 a c']);
    expect(hasUnsaved(local(uci))).toBe(false);
  });

  it('adds nothing to another save, and is put in once', async () => {
    const uci = new RouterUci('a', 'b');
    const save = vi.spyOn(uci, 'save');
    keepOrder(local(uci));
    const wrapped = uci.save;
    keepOrder(local(uci));
    expect(uci.save).toBe(wrapped);
    uci.move('b', 'a');
    await uci.save();
    expect(save).toHaveBeenCalledOnce();
    expect(uci.names()).toBe('b a');
    uci.state.deletes.podkop = { a: { label: true } };
    await uci.save();
    expect(save).toHaveBeenCalledTimes(2);
  });

  it('tells a save the router did not take', async () => {
    const uci = new RouterUci('a', 'b');
    uci.save = () => Promise.reject(new Error('no answer'));
    keepOrder(local(uci));
    change(uci);
    await expect(uci.save()).rejects.toThrow('no answer');
  });
});

describe('unsavedRecords', () => {
  it('are those uci.changes() would have of the same', () => {
    const uci = new RouterUci('rule1', 'row1');
    expect(unsavedRecords(uci as unknown as LocalUci)).toEqual([]);
    uci.state.creates.podkop = { row2: { '.type': 'member' } };
    uci.state.changes.podkop = { rule1: { label: 'x', link: ['a'] } };
    uci.state.deletes.podkop = { row1: true, rule1: { url: true } };
    expect(unsavedRecords(uci as unknown as LocalUci)).toEqual([
      ['add', 'row2'],
      ['set', 'rule1', 'label', ''],
      ['set', 'rule1', 'link', ''],
      ['remove', 'row1'],
      ['remove', 'rule1', 'url'],
    ]);
  });
});
