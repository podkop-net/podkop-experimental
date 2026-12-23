import { describe, expect, it, vi } from 'vitest';
import {
  dropUnsaved,
  hasUnsaved,
  keepOrder,
  unsavedRecords,
  type LocalUci,
} from '../unsaved';

// What the page holds and the router does not have yet (unsaved.ts), against a uci.js as far as it goes
// here: its saves write what they send into calls, and it leaves the order out beside a deletion, as
// LuCI's reorderSections does.

type Section = Record<string, unknown> & { '.name': string };

class RouterUci {
  router: Section[];
  calls: string[] = [];
  state: LocalUci['state'] = {
    creates: {},
    changes: {},
    deletes: {},
    reorder: {},
  };
  values: Record<string, Section> = {};

  constructor(...names: string[]) {
    this.router = names.map((name) => ({ '.name': name }));
    this.load();
  }

  load() {
    this.values = Object.fromEntries(
      this.router.map((section, index) => [
        section['.name'],
        { ...section, '.index': index },
      ]),
    );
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
    dropUnsaved(local(uci));
    expect(hasUnsaved(local(uci))).toBe(false);
    uci.move('b', 'a');
    expect(hasUnsaved(local(uci))).toBe(true);
    dropUnsaved(local(uci));
    expect(hasUnsaved(local(uci))).toBe(false);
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
