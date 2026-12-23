import { readFileSync } from 'fs';
import { join } from 'path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  noticeBlock,
  noticeCodes,
  noticeText,
  noticeWords,
} from '../noticeTexts';
import { FakeNode } from './viewHarness';

// The texts of the notices are those of the backend: a code or a word it gets and the page has none
// for is a text the user does not see.
const root = join(__dirname, '../../../..');
const go = readFileSync(join(root, 'src/backend/notice/codes.go'), 'utf8');
const names = Object.fromEntries(
  [...go.matchAll(/^\t(\w+)\s+(?:Code\s+)?= "([^"]*)"$/gm)].map((match) => [
    match[1],
    match[2],
  ]),
);
function table(start: string, line: RegExp): [string, string][] {
  const text = go.slice(go.indexOf(start));
  return [...text.slice(0, text.indexOf('\n}\n')).matchAll(line)].map(
    (match) => [names[match[1]], JSON.parse(match[2])],
  );
}
const backendCodes = table(
  'var kinds = ',
  /^\t(\w+):\s+\{text: ("(?:[^"\\]|\\.)*")/gm,
);
const backendWords = table(
  'var words = ',
  /^\t(\w+):\s+("(?:[^"\\]|\\.)*"),/gm,
);

describe('the texts of the notices', () => {
  it('are those of the backend, every code and every word', () => {
    expect(backendCodes.length).toBe(56);
    expect(backendWords.length).toBe(36);
    expect(Object.fromEntries(noticeCodes())).toEqual(
      Object.fromEntries(backendCodes),
    );
    expect(Object.fromEntries(noticeWords())).toEqual(
      Object.fromEntries(backendWords),
    );
  });

  it('name a switch, its tab and a button as the page does', () => {
    const page = (file: string) => readFileSync(join(root, file), 'utf8');
    const settings = page(
      'luci-app-podkop/htdocs/luci-static/resources/view/podkop/settings.js',
    );
    const [, tab, label] =
      /"(\w+)",\s+form\.Flag,\s+"tor_unrestricted",\s+_\("([^"]+)"\)/.exec(
        settings,
      )!;
    const [, title] = new RegExp(`tab\\("${tab}", _\\("([^"]+)"\\)`).exec(
      settings,
    )!;
    expect(noticeCodes().get('tor_restricted')).toContain(
      `“${label}” (Settings → ${title})`,
    );
    const [, choose] = /_\('(Use only [^']+)'\)/.exec(
      page(
        'fe-app-podkop/src/podkop/tabs/dashboard/partials/renderServerWindow.ts',
      ),
    )!;
    expect(noticeCodes().get('converted_choice')).toContain(`“${choose}”`);
  });

  it('have the same places in Russian', () => {
    const catalogue = readFileSync(
      join(root, 'fe-app-podkop/locales/podkop.ru.po'),
      'utf8',
    );
    const places = (text: string) => (text.match(/\{\w+\}/g) ?? []).sort();
    const russian = new Map(
      [...catalogue.matchAll(/^msgid "(.+)"\nmsgstr "(.*)"$/gm)].map(
        ([, en, ru]) => [en, ru],
      ),
    );
    [...noticeCodes().values(), ...noticeWords().values()].forEach((text) => {
      const translated = russian.get(text) ?? '';
      expect(translated, text).not.toBe('');
      expect(places(translated), text).toEqual(places(text));
    });
  });
});

describe('noticeText', () => {
  it('puts the names, the count and the arguments into their places', () => {
    expect(
      noticeText({
        code: 'server_not_in_build',
        names: ['Germany #2', 'NL'],
        count: 2,
        args: ['vmess', 'full'],
      }),
    ).toBe(
      'Left out: Germany #2, NL. This package has no protocol vmess: the package podkop-exp-full has it.',
    );
    expect(
      noticeText({
        code: 'domains_left_out',
        names: ['a_b', 'c d', 'e'],
        count: 12,
      }),
    ).toBe('Not a domain, left out: a_b, c d, e, … (in all: 12).');
  });

  it('points at a link without a name by its place', () => {
    expect(
      noticeText({
        code: 'server_refused',
        rows: [2, 7],
        count: 2,
        args: ['bad port'],
      }),
    ).toBe('Left out: #2, #7. sing-box does not take it: bad port.');
  });

  it('takes an argument for a word only when it is one', () => {
    const text = (arg: string) =>
      noticeText({
        code: 'server_through_left_out',
        names: ['A'],
        count: 1,
        args: [arg],
      });
    expect(text('gone')).toContain('through it is not there,');
    // an outbound of the user named so comes in quotes
    expect(text('"gone"')).toContain('through "gone", which');
    // nor is a name of a method of an object a word
    expect(text('constructor')).toContain('through constructor, which');
  });

  it('puts nothing into a name that looks like a place', () => {
    expect(
      noticeText({
        code: 'server_refused',
        names: ['{1} {count}'],
        count: 1,
        args: ['{names}'],
      }),
    ).toBe('Left out: {1} {count}. sing-box does not take it: {names}.');
  });

  it('closes the gap of a value the router does not repeat', () => {
    expect(
      noticeText({ code: 'setting_replaced', count: 1, args: ['default'] }),
    ).toBe('The value cannot be used here: the default is used.');
  });

  it('has no text for a code it does not know', () => {
    expect(noticeText({ code: 'of_a_newer_router', count: 1 })).toBe('');
    expect(noticeText({ code: 'toString', count: 1 })).toBe('');
  });
});

describe('noticeBlock', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'E',
      (tag: string, attrs: never, children: unknown) =>
        new FakeNode(tag, attrs, children),
    );
  });

  it('gives a text as an only child of a list, which LuCI makes a text node of', () => {
    const block = noticeBlock([
      { text: '<img src=x onerror=alert(1)>' },
      { text: 'b', note: true },
    ]) as unknown as FakeNode;
    expect(block.elements.map((line) => line.children)).toEqual([
      ['<img src=x onerror=alert(1)>'],
      ['b'],
    ]);
    expect(block.elements[1].attrs.class).toContain('pdk-notice-note');
  });
});
