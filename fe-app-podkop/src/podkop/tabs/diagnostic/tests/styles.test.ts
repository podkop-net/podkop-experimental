import { describe, expect, it } from 'vitest';
import { styles } from '../styles';

// [selector, declarations] of every rule of the tab that is of a check block
const rules = [
  ...styles.matchAll(/^(\.pdk_diagnostic_alert[^{]*)\{([^}]*)\}/gm),
];

describe('the blocks of the checks', () => {
  // the title, the summary and the lines were yellow on white in a warning: 1.6:1 in Bootstrap
  it('colour the border and the icons, not the words', () => {
    expect(rules.length).toBeGreaterThan(10);
    const coloured = rules
      .filter(([, , body]) => /(^|[;\s])color:/.test(body))
      .map(([, selector]) => selector.trim())
      // a server without a delay stays red: one looks for it in a list of dozens
      .filter((selector) => !selector.endsWith('__server--silent'));
    expect(coloured).toHaveLength(6);
    coloured.forEach((selector) => expect(selector).toMatch(/__icon$/));
  });
});
