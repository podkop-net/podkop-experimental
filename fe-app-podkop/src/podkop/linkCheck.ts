import { PodkopShellMethods } from './methods';
import { logger } from './services';
import type { Podkop } from './types';

// The links and the outbound JSON of a source are asked of the router while its window is open: the
// engine of its build takes each as the configuration would (check_links). What it does not take is
// told under the field (notices.ts) and keeps nothing from being saved: the router leaves such a
// server out, the rest runs.

// uhttpd takes no more than 64 KB of a request to /ubus (UH_UBUS_MAX_POST_SIZE) and answers
// a larger one with an error: the links are asked in parts well below that
const PART_BYTES = 40000;

// linkBatches splits the links into parts of PART_BYTES of JSON at most, a link that is longer
// alone
export function linkBatches(links: string[]): string[][] {
  const parts: string[][] = [];
  let part: string[] = [];
  let size = 0;
  for (const link of links) {
    const bytes = JSON.stringify(link).length + 1;
    if (part.length && size + bytes > PART_BYTES) {
      parts.push(part);
      part = [];
      size = 0;
    }
    part.push(link);
    size += bytes;
  }
  if (part.length) parts.push(part);
  return parts;
}

// checkLinks asks the router about them, the answers in the same order; null when it did not answer
export async function checkLinks(
  links: string[],
): Promise<Podkop.LinkCheck[] | null> {
  const answers: Podkop.LinkCheck[] = [];
  try {
    for (const part of linkBatches(links)) {
      const answer = await PodkopShellMethods.checkLinks(part);
      if (
        !answer.success ||
        !Array.isArray(answer.data) ||
        answer.data.length !== part.length
      ) {
        logger.warn('[LINKS]', 'the router did not check the links');
        return null;
      }
      answers.push(...answer.data);
    }
  } catch (err) {
    logger.warn('[LINKS]', 'the router did not check the links:', err);
    return null;
  }
  return answers;
}

// how many names and places a notice has at most, as those of the router
const MAX_NAMES = 3;

export interface RefusedItem extends Podkop.NoticeItem {
  names: string[];
  error?: string;
}

// refusedItems makes notices of the answers, as the router makes them of the settings applied: those
// refused for the same reason are one. A link is told by its name or its place, never by its text,
// which is a secret; names are those of the texts that have none in them. A backend without the codes
// (before 0.8.29) gives its reason in words only.
export function refusedItems(
  answers: Podkop.LinkCheck[],
  names: string[] = [],
): RefusedItem[] {
  const items = new Map<string, RefusedItem>();
  answers.forEach(({ ok, code, args, error, name }, index) => {
    if (ok) return;
    const key = JSON.stringify(code ? [code, args] : [error]);
    let item = items.get(key);
    if (!item) {
      item = { code: code ?? '', args, error, names: [], count: 0 };
      items.set(key, item);
    }
    item.count++;
    const shown = name || names[index] || '#' + (index + 1);
    if (item.names.length < MAX_NAMES && !item.names.includes(shown)) {
      item.names.push(shown);
    }
  });
  return [...items.values()];
}

// A thing that keeps the settings from being saved, or is left out of them, with the window that
// fixes it
export interface SaveProblem {
  heading: string;
  lines: string[];
  show?: () => void;
}

// showSaveProblems tells them, each with a button that opens the window where it is fixed; outro is
// a last line under them
export function showSaveProblems(
  title: string,
  intro: string,
  problems: SaveProblem[],
  outro?: string,
) {
  ui.showModal(title, [
    E('p', {}, [intro]),
    E(
      'ul',
      { class: 'pdk-problems' },
      problems.map((problem) =>
        E('li', {}, [
          E('strong', {}, [problem.heading]),
          ...problem.lines.map((line) => E('div', {}, [line])),
          problem.show
            ? E('div', {}, [
                E(
                  'button',
                  {
                    class: 'cbi-button cbi-button-action',
                    click: () => {
                      ui.hideModal();
                      problem.show?.();
                    },
                  },
                  [_('Show')],
                ),
              ])
            : '',
        ]),
      ),
    ),
    outro ? E('p', {}, [outro]) : '',
    E('div', { class: 'right' }, [
      E('button', { class: 'cbi-button', click: () => ui.hideModal() }, [
        _('Close'),
      ]),
    ]),
  ]);
}
