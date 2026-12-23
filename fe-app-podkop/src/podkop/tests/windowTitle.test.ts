import { describe, expect, it } from 'vitest';
import { loadView } from './viewHarness';

// The title of the window of a source or a rule holds a name, a stranger's where it is that of a pasted
// link. LuCI reads it as HTML twice: form.js makes a text of it (stripTags), and ui.showModal writes that
// text as innerHTML.

const entities: Record<string, string> = { lt: '<', gt: '>', amp: '&' };
const decoded = (html: string) =>
  html.replace(/&(?:#(\d+)|(lt|gt|amp));/g, (_match, code, name) =>
    code ? String.fromCharCode(Number(code)) : entities[name],
  );
const withoutTags = (html: string) => html.replace(/<[^>]*>/g, '');

const stripTags = (title: string) =>
  /[<>&]/.test(title) ? decoded(withoutTags(title)) : title;

const NAMES = [
  'plain name',
  '<img src=x onerror=run()>',
  '&lt;img src=x onerror=run()&gt;',
  '&amp;lt;img src=x onerror=run()&amp;gt;',
  'A & B "C"',
];

describe('the title of a window', () => {
  const shown = (title: string, name: string) => {
    const html = stripTags(title);
    // nothing of it is markup, and the user reads the name as it is
    expect(html).not.toMatch(/[<>]/);
    expect(decoded(html)).toContain(` » ${name}`);
  };

  it.each(NAMES)('of a source is a text: %s', (name) => {
    const link = `vless://u@a.example:443#${encodeURIComponent(name)}`;
    const view = loadView('source.js', {
      src1: { '.type': 'source', type: 'links', link: [link] },
      src2: {
        '.type': 'source',
        type: 'json',
        outbound_json: JSON.stringify({ type: 'socks', tag: name }),
      },
      src3: { '.type': 'source', type: 'links', label: name },
    });
    view.exports.createSourceContent(view.section, []);
    for (const source of ['src1', 'src2', 'src3'])
      shown(view.section.modaltitle(source) as string, name);
  });

  it.each(NAMES)('of a rule is a text: %s', (name) => {
    const view = loadView('rules.js', {
      rule1: { '.type': 'section', label: name },
    });
    view.exports.createRulesContent(view.section, [], null, []);
    shown(view.section.modaltitle('rule1') as string, name);
  });
});
