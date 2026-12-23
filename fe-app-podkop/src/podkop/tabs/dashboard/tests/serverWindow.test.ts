import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { serverView, type ServerViewInput } from '../helpers/serverView';
import { PRESS_GUARD_MS } from '../helpers/pressGuard';
import { createServerWindow } from '../serverWindow';
import type { Podkop } from '../../../types';
import { fakeDom } from './fakeDom';

const toasts: string[] = [];
vi.mock('../../../../helpers/showToast', () => ({
  showToast: (text: string) => toasts.push(text),
}));

const outbound = (
  code: string,
  change: Partial<Podkop.Outbound> = {},
): Podkop.Outbound => ({
  code,
  displayName: `Server ${code}`,
  latency: 100,
  type: 'VLESS',
  selected: false,
  inUse: false,
  selectable: true,
  ...change,
});

const CHECK = 'pdk-server-window__check';
const CHOOSE = 'pdk-server-window__choose';
const AUTOMATIC = 'pdk-server-window__automatic';
const CLOSE = 'pdk-server-window__close';
const APPLY = 'pdk-cure__apply';
const LIMIT: Podkop.Verdict = { block: 'limit', source: 'active', kb: 16 };
const FREEZE: Podkop.Verdict = {
  block: 'freeze',
  source: 'active',
  kb: 16,
};

let dom: ReturnType<typeof fakeDom>;
let clock = 0;

function setup(
  rule: Partial<Podkop.OutboundGroup> = {},
  outbounds = [outbound('a'), outbound('b')],
) {
  const input: ServerViewInput = {
    sections: [
      {
        withTagSelect: true,
        rule: 'main',
        code: 'main-out',
        displayName: 'YouTube',
        outbounds,
        route: {
          mode: 'auto',
          tier: 0,
          code: 'a',
          displayName: 'Server a',
          latency: 100,
        },
        ...rule,
      },
    ],
    detect: {
      verdicts: {},
      servers: {
        a: { hash: '1', via: '' },
        b: { hash: '2', via: '' },
      },
      staleCures: 0,
      requested: {},
      probing: '',
      queued: [],
      noprobe: [],
      batch: null,
    },
    at: 0,
    now: 0,
    verdictAge: () => undefined,
  };
  const actions = {
    onCheck: vi.fn(),
    onApply: vi.fn(),
    onClear: vi.fn(),
    onSuggestMask: vi.fn(),
    onChoose: vi.fn(async () => true),
    onAutomatic: vi.fn(async () => true),
  };
  const window = createServerWindow({
    read: (name, tag) => serverView(input, name, tag),
    servers: () => input.detect.servers,
    actions,
  });
  // the tile it is opened from
  const tile = E('button', {}, []);
  document.body.appendChild(
    E('div', { class: 'pdk_dashboard-page__rule', 'data-section': 'main' }, [
      E('div', { 'data-tag': 'a' }, [tile]),
    ]),
  );
  return { input, actions, window, tile };
}

const later = (ms = PRESS_GUARD_MS) => (clock += ms);
const settle = () => new Promise((resolve) => setTimeout(resolve));

describe('the window of a server', () => {
  beforeEach(() => {
    dom = fakeDom();
    clock = 1000;
    vi.stubGlobal('performance', { now: () => clock });
  });
  afterEach(() => vi.unstubAllGlobals());

  it('says what is known of the server and asks for the choice in words', () => {
    const { window, input } = setup();
    input.detect.verdicts.a = { block: 'none', source: 'active' } as never;
    window.open('main', 'a');
    expect(dom.shown()).toBe(true);
    expect(dom.modal.textContent).toContain('Server a');
    expect(dom.modal.textContent).toContain('VLESS · 100 ms');
    expect(dom.modal.textContent).toContain('Rule “YouTube”');
    expect(dom.modal.textContent).toContain(
      'The rule will stay on this server even if it stops answering. Open connections of the rule will break once.',
    );
    expect(dom.find(CHOOSE)!.textContent).toBe('Use only this server');
    expect(dom.modal.textContent).not.toContain('does not answer');
  });

  it('starts nothing for 500 ms after it opened: every button but Close', () => {
    const { window, actions, input } = setup();
    input.detect.verdicts.a = FREEZE;
    window.open('main', 'a');
    const press = () =>
      [CHECK, CHOOSE, APPLY, 'pdk-cure__suggest'].forEach((name) =>
        dom.find(name)?.press(),
      );
    expect(dom.find(APPLY)).toBeTruthy();
    later(PRESS_GUARD_MS - 1);
    press();
    expect(actions.onCheck).not.toHaveBeenCalled();
    expect(actions.onChoose).not.toHaveBeenCalled();
    expect(actions.onApply).not.toHaveBeenCalled();
    expect(actions.onSuggestMask).not.toHaveBeenCalled();
    expect(actions.onClear).not.toHaveBeenCalled();
    later(1);
    dom.find(CHECK)!.press();
    expect(actions.onCheck).toHaveBeenCalledOnce();
    dom.find(CHOOSE)!.press();
    expect(actions.onChoose).toHaveBeenCalledOnce();
  });

  it('starts nothing again for 500 ms when a button moved under the finger', () => {
    const { window, actions, input } = setup();
    window.open('main', 'a');
    later();
    // the check is over: the treatment comes in, and what is below it moves
    input.detect = { ...input.detect, verdicts: { a: FREEZE } };
    window.update();
    dom.find(CHOOSE)!.press();
    expect(actions.onChoose).not.toHaveBeenCalled();
    later();
    // a line that only says something else moves nothing, and holds no press
    input.sections[0].outbounds[0].latency = 120;
    window.update();
    expect(dom.modal.textContent).toContain('120 ms');
    dom.find(CHOOSE)!.press();
    expect(actions.onChoose).toHaveBeenCalledOnce();
  });

  it('chooses the server by its button, closes, and gives the focus back to the tile', async () => {
    const { window, actions, tile } = setup();
    window.open('main', 'a');
    expect(dom.focused().className).toContain(CLOSE);
    later();
    dom.find(CHOOSE)!.press();
    expect(actions.onChoose.mock.calls[0]).toEqual([
      expect.objectContaining({ selector: 'main-out' }),
    ]);
    // the answer is on its way: a second press does nothing
    expect(dom.find(CHOOSE)!.attrs.disabled).toBe('disabled');
    await settle();
    expect(dom.shown()).toBe(false);
    expect(dom.focused()).toBe(tile);
    expect(actions.onChoose).toHaveBeenCalledOnce();
  });

  it('stays open when the server was not chosen', async () => {
    const { window, actions } = setup();
    actions.onChoose.mockResolvedValue(false);
    window.open('main', 'a');
    later();
    dom.find(CHOOSE)!.press();
    await settle();
    expect(dom.shown()).toBe(true);
    expect(dom.find(CHOOSE)!.attrs.disabled).toBeNull();
  });

  it('closes on Escape and chooses nothing, also after its parts were drawn again', () => {
    const { window, actions, input, tile } = setup();
    window.open('main', 'a');
    later();
    dom.find(CHECK)!.focus();
    input.detect = { ...input.detect, probing: 'a' };
    window.update();
    expect(dom.modal.textContent).toContain('Checking now');
    expect(dom.find(CHECK)).toBeNull();
    // the button that had the focus is gone: outside of the window Escape would do nothing
    expect(dom.focused().className).toContain(CLOSE);
    dom.escape();
    expect(dom.shown()).toBe(false);
    expect(dom.focused()).toBe(tile);
    expect(actions.onChoose).not.toHaveBeenCalled();
    expect(actions.onCheck).not.toHaveBeenCalled();
  });

  it('keeps the focus where it is when a check begins and ends', () => {
    const { window, input } = setup();
    input.detect.verdicts.a = LIMIT;
    window.open('main', 'a');
    // the button of the check goes and comes back above both
    for (const control of [
      dom.find(CHOOSE)!,
      document.getElementById('pdk-cure-sni') as HTMLElement,
    ]) {
      control.focus();
      for (const probing of ['a', '']) {
        input.detect = { ...input.detect, probing };
        window.update();
        expect(!!dom.find(CHECK)).toBe(!probing);
        expect(dom.focused()).toBe(control);
      }
    }
  });

  it('keeps the Tab key inside: past the last control comes the first, and back', () => {
    const { window, input } = setup();
    input.detect.verdicts.a = LIMIT;
    window.open('main', 'a');
    expect(dom.focused().className).toContain(CLOSE);
    expect(dom.tab()).toBe(true);
    expect(dom.focused()).toBe(dom.find(CHECK));
    // (in between the browser goes on by itself)
    expect(dom.tab()).toBe(false);
    expect(dom.tab(true)).toBe(true);
    expect(dom.focused().className).toContain(CLOSE);
    // without the button of the check the first is a radio button: the one that is on
    input.detect = { ...input.detect, probing: 'a' };
    window.update();
    expect(dom.tab()).toBe(true);
    expect(dom.focused().attrs).toMatchObject({ value: 'spoof' });
    expect(dom.tab(true)).toBe(true);
    expect(dom.focused().className).toContain(CLOSE);
  });

  it('shows the treatment for a verdict that comes while it is open, and keeps what was typed', () => {
    const { window, actions, input } = setup();
    window.open('main', 'a');
    expect(dom.modal.querySelector('.pdk-cure')).toBeNull();
    input.detect = { ...input.detect, verdicts: { a: LIMIT } };
    window.update();
    expect(dom.modal.querySelector('.pdk-cure')).toBeTruthy();
    const kinds = dom.modal
      .querySelectorAll('input')
      .filter(
        (input) => input.attrs.name === 'pdk-cure' && !input.attrs.disabled,
      )
      .map((input) => input.attrs.value);
    expect(kinds).toContain('spoof');
    // the user picks the mask and types its name; then the detector says it once more, in other words
    const mask = dom.modal.querySelector('input[value="spoof"]')!;
    (mask.attrs.change as () => void)();
    const sni = document.getElementById('pdk-cure-sni') as HTMLInputElement;
    sni.value = 'packagist.org';
    (sni as unknown as { attrs: { input: () => void } }).attrs.input();
    input.detect = {
      ...input.detect,
      verdicts: { a: { ...LIMIT, kb: 17 } },
    };
    window.update();
    expect(document.getElementById('pdk-cure-sni')).not.toBe(sni);
    later();
    dom.find(APPLY)!.press();
    expect(actions.onApply).toHaveBeenCalledWith(
      expect.objectContaining({ code: 'a', hash: '1' }),
      'spoof',
      'packagist.org',
    );
  });

  // the button did nothing at all, and said nothing
  it('says that there is nothing to apply with no treatment chosen and none stored', () => {
    const { window, actions, input } = setup();
    toasts.length = 0;
    input.detect.verdicts.a = LIMIT;
    window.open('main', 'a');
    const none = dom.modal.querySelector('input[value="none"]')!;
    (none.attrs.change as () => void)();
    input.detect = {
      ...input.detect,
      verdicts: { a: { ...LIMIT, kb: 17 } },
    };
    window.update();
    later();
    dom.find(APPLY)!.press();
    expect(actions.onApply).not.toHaveBeenCalled();
    expect(actions.onClear).not.toHaveBeenCalled();
    expect(toasts).toEqual([
      'Nothing to apply: this server has no treatment, and none is chosen above.',
    ]);
  });

  it('has no button to apply where no treatment fits the way to the server', () => {
    const { window, input } = setup();
    input.detect.servers.a = { hash: '1', via: 'relay' };
    input.sections[0].outbounds[0] = outbound('a', { via: 'relay' });
    input.detect.verdicts.a = { block: 'hellodrop', source: 'active' };
    window.open('main', 'a');
    expect(dom.modal.querySelector('.pdk-cure')).toBeTruthy();
    expect(dom.modal.textContent).toContain('reached directly');
    expect(dom.find(APPLY)).toBeFalsy();
  });

  it('puts a mask that was found into the field of the server it was found for, and of no other', () => {
    const { window, actions, input } = setup();
    input.detect.verdicts = { a: LIMIT, b: LIMIT };
    const field = () =>
      document.getElementById('pdk-cure-sni') as HTMLInputElement;
    window.open('main', 'a');
    later();
    dom.find('pdk-cure__suggest')!.press();
    const [, , found] = actions.onSuggestMask.mock.calls[0] as unknown as [
      unknown,
      unknown,
      (sni: string) => void,
    ];
    // the block was drawn again while the search ran
    input.detect.verdicts.a = { ...LIMIT, kb: 17 };
    window.update();
    found('packagist.org');
    expect(field().value).toBe('packagist.org');
    // the window is of another server when the search ends
    window.close();
    window.open('main', 'b');
    found('packagist.org');
    expect(field().value).toBe('');
  });

  it('does not advise a check that is under way', () => {
    const { window, input } = setup();
    const advice = 'Press “Check server” to learn why.';
    input.detect.verdicts.a = {
      block: 'unreachable',
      source: 'passive',
    } as never;
    window.open('main', 'a');
    expect(dom.modal.textContent).toContain(advice);
    input.detect = { ...input.detect, queued: ['a'] };
    window.update();
    expect(dom.modal.textContent).toContain('Waiting for its turn.');
    expect(dom.modal.textContent).not.toContain(advice);
    // what the last check found stays until the next one is done
    input.detect.verdicts.a = LIMIT;
    window.update();
    expect(dom.find(APPLY)).toBeTruthy();
    expect(dom.modal.textContent).toContain('16');
  });

  it('offers the way back for a server chosen by hand, and says when it does not answer', async () => {
    const { window, actions } = setup(
      { route: { mode: 'manual' } as Podkop.OutboundRoute },
      [
        outbound('a', {
          selected: true,
          active: true,
          latency: 0,
          test: { result: 'silent', age_s: 3 },
        }),
        outbound('b'),
      ],
    );
    window.open('main', 'a');
    expect(dom.modal.textContent).toContain('in use, chosen by hand');
    expect(dom.modal.textContent).toContain(
      'Rule “YouTube”: this server is chosen by hand.',
    );
    expect(dom.modal.textContent).toContain(
      'It does not answer now. The rule stays on it because it was chosen by hand.',
    );
    expect(dom.find(CHOOSE)).toBeNull();
    later();
    dom.find(AUTOMATIC)!.press();
    await settle();
    expect(actions.onAutomatic).toHaveBeenCalledOnce();
    expect(dom.shown()).toBe(false);
  });

  it('says that the server has left the list, with nothing to press', () => {
    const { window, input } = setup();
    window.open('main', 'a');
    input.sections = [{ ...input.sections[0], outbounds: [outbound('b')] }];
    window.update();
    expect(dom.modal.textContent).toContain(
      'This server is no longer in the rule: its list has changed.',
    );
    expect(dom.find(CHOOSE)).toBeNull();
    expect(dom.find(CHECK)).toBeNull();
    dom.escape();
    expect(dom.shown()).toBe(false);
  });

  it('comes back after a question that took its place, and does not draw over it', () => {
    const { window, input } = setup();
    window.open('main', 'a');
    ui.showModal('Server check', [E('p', {}, ['a question'])]);
    expect(window.isOpen()).toBe(false);
    input.sections[0].outbounds[0].latency = 7;
    window.update();
    expect(dom.modal.textContent).toContain('a question');
    window.reopen();
    expect(window.isOpen()).toBe(true);
    expect(dom.modal.textContent).toContain('VLESS · 7 ms');
  });

  it('comes back in the place of a question also when the server is gone: the question would stay for good', () => {
    const { window, input } = setup();
    window.open('main', 'a');
    ui.showModal('Server check', [E('p', {}, ['a question'])]);
    input.sections = [{ ...input.sections[0], outbounds: [outbound('b')] }];
    window.update();
    window.reopen();
    expect(window.isOpen()).toBe(true);
    expect(dom.modal.textContent).not.toContain('a question');
    expect(dom.modal.textContent).toContain('Server a');
    expect(dom.modal.textContent).toContain(
      'This server is no longer in the rule: its list has changed.',
    );
    dom.escape();
    expect(dom.shown()).toBe(false);
  });
});

describe('the choice by hand in the window', () => {
  const choiceOf = (
    rule: Partial<Podkop.OutboundGroup>,
    outbounds: Podkop.Outbound[],
    tag = outbounds[0].code,
  ) => {
    const { input } = setup(rule, outbounds);
    const view = serverView(input, 'main', tag);
    if (typeof view === 'string') throw new Error(view);
    return view;
  };
  beforeEach(() => (dom = fakeDom()));
  afterEach(() => vi.unstubAllGlobals());

  it('is not offered where it would choose nothing', () => {
    // a rule of one server, with a URL test of its own (a subscription, or check URLs of the rule)
    expect(choiceOf({}, [outbound('a')]).choice).toBe('none');
    // and one without
    expect(choiceOf({ withTagSelect: false }, [outbound('a')]).choice).toBe(
      'none',
    );
    // what the selector does not offer: the fallback Directly
    expect(
      choiceOf(
        {},
        [outbound('a'), outbound('direct-out', { selectable: false })],
        'direct-out',
      ).choice,
    ).toBe('none');
    // one server with a fallback: the choice passes the fallback by
    expect(
      choiceOf({ tiers: ['Fastest', 'Fallback 1'] }, [
        outbound('a'),
        outbound('direct-out', { selectable: false }),
      ]),
    ).toMatchObject({ choice: 'offered', fallbacks: true });
  });

  it('offers the way back also for the only server of a rule, chosen before the update', () => {
    expect(
      choiceOf({ route: { mode: 'manual' } as Podkop.OutboundRoute }, [
        outbound('a', { selected: true }),
      ]).choice,
    ).toBe('chosen');
  });

  it('knows a server that does not answer from its test and from its check', () => {
    const { input } = setup();
    const silent = () => {
      const view = serverView(input, 'main', 'a');
      return typeof view !== 'string' && view.silent;
    };
    expect(silent()).toBe(false);
    const [tile] = input.sections[0].outbounds;
    // no delay alone is not a failure: it may never have been tested
    tile.latency = 0;
    expect(silent()).toBe(false);
    tile.test = { result: 'silent', age_s: 5 };
    expect(silent()).toBe(true);
    // what an old test says is not of now
    tile.test = { result: 'old', age_s: 500 };
    expect(silent()).toBe(false);
    input.detect.verdicts.a = { block: 'unreachable', source: 'active' };
    expect(silent()).toBe(true);
    // the test after the check passed: connections go through it
    tile.test = { result: 'answer', delay: 54, age_s: 1 };
    expect(silent()).toBe(false);
  });

  it('says of which test the number is, and when the test and the check do not agree', () => {
    const { input } = setup();
    const lines = () => {
      const view = serverView(input, 'main', 'a');
      return typeof view === 'string' ? [] : view.lines;
    };
    input.sections[0].outbounds[0].test = {
      result: 'old',
      delay: 100,
      age_s: 960,
    };
    expect(lines()).toEqual([
      'VLESS · 100 ms',
      'This number is from the last test, 16 min ago. “Test latency” tests the server now.',
    ]);
    input.detect.verdicts.a = {
      block: 'none',
      source: 'active',
      test: { result: 'failed' },
    };
    expect(lines().pop()).toBe(
      'But the latency test right after the check failed: the check URLs of its rule do not open through this server.',
    );
  });
});
