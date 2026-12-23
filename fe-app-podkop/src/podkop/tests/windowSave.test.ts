import { readFileSync } from 'fs';
import { join } from 'path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  redrawWindow,
  saveWindow,
  tellWindow,
  windowProblems,
  type WindowMap,
} from '../windowSave';
import { FakeNode } from './viewHarness';

// The Save of a window (windowSave.ts): what is wrong is told above the buttons, and nothing is
// written then. The window is one of LuCI as far as it is asked: the menu of the tabs before their
// group, a pane a tab, a frame a field, the buttons.

type Fn = (...args: unknown[]) => unknown;
type Instance = Record<string, unknown>;

const instances = new Map<FakeNode, Instance>();

interface Field {
  name: string;
  title: string;
  tab?: string;
  active?: boolean;
  error?: string;
  // a text typed into the field and refused by it
  typed?: { text: string; reason: string };
}

function drawWindow(fields: Field[], tabs: Record<string, string>) {
  const frames: Record<string, FakeNode> = {};
  const inputs: Record<string, FakeNode & { value?: string }> = {};
  const frameOf = (field: Field) => {
    const input: FakeNode & { value?: string } = new FakeNode('input', {
      class: field.typed ? 'cbi-input-invalid' : '',
      'data-tooltip': field.typed?.reason ?? '',
    });
    input.value = field.typed?.text ?? '';
    const frame = new FakeNode(
      'div',
      { 'data-field': `cbid.podkop.rule1.${field.name}` },
      [input],
    );
    instances.set(frame, {
      option: field.name,
      title: field.title,
      isActive: () => field.active !== false,
      isValid: () => !field.error,
      getValidationError: () => field.error ?? '',
      stripTags: (text: string) => text.replace(/<[^>]*>/g, ''),
    });
    frames[field.name] = frame;
    inputs[field.name] = input;
    return frame;
  };
  const names = Object.keys(tabs);
  const clicked: string[] = [];
  const panes = names.map(
    (tab, index) =>
      new FakeNode(
        'div',
        {
          'data-tab': tab,
          'data-tab-title': tabs[tab],
          'data-tab-active': String(index === 0),
        },
        fields.filter((field) => field.tab === tab).map(frameOf),
      ),
  );
  const menu = new FakeNode(
    'ul',
    { class: 'cbi-tabmenu' },
    names.map((tab) => {
      const link = new FakeNode('a');
      link.click = () => {
        clicked.push(tab);
        panes.forEach((pane, index) => {
          pane.attrs['data-tab-active'] = String(names[index] === tab);
        });
      };
      return new FakeNode('li', { 'data-tab': tab }, [link]);
    }),
  );
  const root = new FakeNode('div', { class: 'cbi-map' }, [
    menu,
    new FakeNode('div', {}, panes),
    ...fields.filter((field) => !field.tab).map(frameOf),
  ]);
  const buttons = new FakeNode('div', { class: 'button-row' });
  buttons.scrollIntoView = vi.fn();
  const modal = new FakeNode('div', { class: 'modal cbi-modal' }, [
    root,
    buttons,
  ]);
  const map = {
    root,
    checkDepends: vi.fn(),
    save: vi.fn(() => Promise.resolve()),
  };
  const message = () => modal.querySelector('.pdk-window-problems');
  return {
    map: map as unknown as WindowMap,
    fields,
    frames,
    inputs,
    root,
    modal,
    buttons,
    clicked,
    message,
    lines: () => message()?.elements.map((line) => line.textContent) ?? [],
  };
}

const TABS = { main: 'Main', servers: 'Servers', extra: 'Extra' };

beforeEach(() => {
  instances.clear();
  vi.stubGlobal('E', (tag: string, attrs: never, children: unknown) => {
    return new FakeNode(tag, attrs, children);
  });
  vi.stubGlobal('L', {
    dom: { findClassInstance: (node: FakeNode) => instances.get(node) ?? null },
  });
});

describe('a Save of a window with a wrong field', () => {
  const via = {
    name: 'via',
    title: 'Through',
    tab: 'servers',
    error: 'A row cannot connect through its own source',
  };
  const port = {
    name: 'mixed_proxy_port',
    title: '<b>Mixed Proxy Port</b>',
    tab: 'extra',
    error: 'Expecting: valid port value',
  };

  it('writes nothing, and tells every wrong field with its tab', async () => {
    const win = drawWindow(
      [{ name: 'label', title: 'Name', tab: 'main' }, via, port],
      TABS,
    );
    const save = vi.fn();
    await saveWindow(win.map, save);
    expect(win.map.checkDepends).toHaveBeenCalled();
    expect(save).not.toHaveBeenCalled();
    expect(win.lines()).toEqual([
      'Not saved',
      'Servers, Through: A row cannot connect through its own source',
      'Extra, Mixed Proxy Port: Expecting: valid port value',
    ]);
    expect(win.message()?.getAttribute('role')).toBe('alert');
    // above the buttons, which stay on the screen; the first wrong tab in front
    expect(win.buttons.previousElementSibling).toBe(win.message());
    expect(win.buttons.scrollIntoView).toHaveBeenCalledWith({
      block: 'nearest',
    });
    expect(win.clicked).toEqual(['servers']);
  });

  it('leaves the open tab when a wrong field is on it', async () => {
    const win = drawWindow([via, { ...port, tab: 'main' }], {
      main: 'Main',
      servers: 'Servers',
    });
    await saveWindow(win.map, vi.fn());
    expect(win.clicked).toEqual([]);
  });

  it('has no tab to tell in a window without tabs', async () => {
    const win = drawWindow(
      [
        {
          name: 'url',
          title: 'Subscription address',
          error: 'An address of HTTP or HTTPS is expected',
        },
      ],
      {},
    );
    await saveWindow(win.map, vi.fn());
    expect(win.lines()).toEqual([
      'Not saved',
      'Subscription address: An address of HTTP or HTTPS is expected',
    ]);
  });

  it('asks nothing of a field that is not shown', () => {
    const win = drawWindow([{ ...port, active: false }], TABS);
    expect(windowProblems(win.map)).toEqual([]);
  });

  it('tells a text typed into a list and not taken by it', async () => {
    const win = drawWindow(
      [
        {
          name: 'check_url',
          title: 'Server check URLs of this rule',
          tab: 'servers',
          typed: { text: ' example ', reason: 'Invalid URL format' },
        },
      ],
      TABS,
    );
    const save = vi.fn();
    await saveWindow(win.map, save);
    expect(save).not.toHaveBeenCalled();
    expect(win.lines()[1]).toBe(
      'Servers, Server check URLs of this rule: “example” is not added: Invalid URL format',
    );
  });

  it('follows the fields until every one is right, then saves', async () => {
    vi.useFakeTimers();
    try {
      const fields: Field[] = [{ ...via }, { ...port }];
      const win = drawWindow(fields, TABS);
      await saveWindow(win.map, vi.fn());
      const first = win.message();
      // the same text is not put in anew: the message is an alert
      win.root.emit('widget-change');
      vi.advanceTimersByTime(60);
      expect(win.message()).toBe(first);
      fields[0].error = '';
      win.root.emit('validation-success');
      vi.advanceTimersByTime(60);
      expect(win.lines()).toEqual([
        'Not saved',
        'Extra, Mixed Proxy Port: Expecting: valid port value',
      ]);
      fields[1].error = '';
      win.root.emit('input');
      vi.advanceTimersByTime(60);
      expect(win.message()).toBeNull();
      // no tab moved but at the Save
      expect(win.clicked).toEqual(['servers']);
      const save = vi.fn();
      await saveWindow(win.map, save);
      expect(save).toHaveBeenCalledOnce();
      expect(win.message()).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('a Save of a window the router does not take', () => {
  // the Save of LuCI: the map saved, the window closed, every error dropped
  const luciSave = (map: WindowMap, closed: Fn) => () =>
    map
      .save(null, true)
      .then(closed)
      .catch(() => {});

  it('tells the error until the next Save', async () => {
    vi.useFakeTimers();
    try {
      const win = drawWindow([{ name: 'a', title: 'A', tab: 'main' }], TABS);
      const answers = [
        () => Promise.reject(new Error('XHR request timed out')),
        () => Promise.resolve(),
      ];
      win.map.save = vi.fn(() => (answers.shift() as Fn)() as Promise<unknown>);
      const closed = vi.fn();
      await saveWindow(win.map, luciSave(win.map, closed));
      expect(closed).not.toHaveBeenCalled();
      expect(win.lines()).toEqual(['Not saved', 'XHR request timed out']);
      // a field changed says nothing of a router that did not answer
      win.root.emit('widget-change');
      vi.advanceTimersByTime(60);
      expect(win.lines()).toHaveLength(2);
      await saveWindow(win.map, luciSave(win.map, closed));
      expect(closed).toHaveBeenCalledOnce();
      expect(win.message()).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it('says nothing outside a window', () => {
    const root = new FakeNode('div');
    expect(
      tellWindow({ root } as unknown as WindowMap, true, new Error('x')),
    ).toBe(false);
  });
});

// A row added or deleted draws the window again: what is in its fields is put where it is drawn from,
// a wrong choice too, and nothing is saved
describe('a window drawn again', () => {
  it('holds every field, right or wrong, and a text typed and not taken', async () => {
    const win = drawWindow(
      [
        { name: 'label', title: 'Name', tab: 'main' },
        { name: 'via', title: 'Through', tab: 'servers', error: 'own source' },
        { name: 'port', title: 'Port', tab: 'extra', error: 'empty' },
        {
          name: 'check_url',
          title: 'URLs',
          tab: 'servers',
          typed: { text: 'example', reason: 'Invalid URL format' },
        },
      ],
      TABS,
    );
    const steps: string[] = [];
    const held = (name: string, value: unknown) => {
      const option = instances.get(win.frames[name]) as Instance;
      option.formvalue = () => value;
      option.write = (section: string, text: string) =>
        steps.push(`write ${section}.${name}=${text}`);
      option.remove = (section: string) =>
        steps.push(`remove ${section}.${name}`);
    };
    held('via', 'src1');
    held('port', '');
    Object.assign(win.map, {
      // the parse of LuCI writes the right ones and stops at the first wrong one
      parse: () => {
        steps.push('parse');
        return Promise.reject(new TypeError('own source'));
      },
      load: () => steps.push('load'),
      renderContents: () => {
        steps.push('draw');
        // the fields are new ones: the list has an empty input
        const input: FakeNode & { value?: string; dispatchEvent?: Fn } =
          new FakeNode('input', { type: 'text' });
        input.value = '';
        input.dispatchEvent = (event) =>
          steps.push('typed ' + (event as Event).type);
        win.inputs.check_url = input;
        win.frames.check_url.replaceChildren(
          new FakeNode('div', { class: 'add-item' }, [input]),
        );
      },
      pdkRetell: () => steps.push('tell'),
    });
    await redrawWindow(win.map, () => steps.push('change'));
    expect(steps).toEqual([
      'parse',
      'write rule1.via=src1',
      'remove rule1.port',
      'change',
      'load',
      'draw',
      'typed keyup',
      'tell',
    ]);
    expect(win.inputs.check_url.value).toBe('example');
    expect(win.map.save).not.toHaveBeenCalled();
  });
});

// The windows of the rules and of the sources are saved through it, both made by gridSection
describe('podkop.js', () => {
  const text = readFileSync(
    join(
      __dirname,
      '../../../../luci-app-podkop/htdocs/luci-static/resources/view/podkop/podkop.js',
    ),
    'utf8',
  );

  it('saves the windows of its grids through saveWindow', () => {
    const grid = text.slice(
      text.indexOf('function gridSection('),
      text.indexOf('// The values of the file as the page staged them'),
    );
    expect(grid).toMatch(/handleModalSave = function[\s\S]*main\.saveWindow\(/);
  });
});
