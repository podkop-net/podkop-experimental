import { describe, expect, it, vi } from 'vitest';
import { createKeyedDrawing } from '../helpers/drawKeyed';

interface Part {
  name: string;
  parentNode: unknown;
}

// the part of an element the drawing uses
function container() {
  const list = {
    childNodes: [] as Part[],
    replaceChildren(...next: Part[]) {
      list.childNodes.forEach((node) => (node.parentNode = null));
      next.forEach((node) => (node.parentNode = list));
      list.childNodes = next;
    },
    replaceChild(next: Part, old: Part) {
      list.childNodes[list.childNodes.indexOf(old)] = next;
      old.parentNode = null;
      next.parentNode = list;
    },
  };
  vi.spyOn(list, 'replaceChildren');
  return list;
}

const part = (id: string, key: string) => ({
  id,
  key,
  draw: () => ({ name: `${id}${key}`, parentNode: null }) as unknown as Node,
});

describe('createKeyedDrawing', () => {
  it('draws again only the part that changed', () => {
    const list = container();
    const draw = createKeyedDrawing();
    const show = (...parts: ReturnType<typeof part>[]) =>
      draw(list as unknown as Element, parts);
    show(part('a', '1'), part('b', '1'));
    const [a] = list.childNodes;
    show(part('a', '1'), part('b', '2'));
    expect(list.childNodes[0]).toBe(a);
    expect(list.childNodes.map(({ name }) => name)).toEqual(['a1', 'b2']);
    expect(list.replaceChildren).toHaveBeenCalledOnce();
    // a rule came: the others keep their nodes
    show(part('c', '1'), part('a', '1'), part('b', '2'));
    expect(list.childNodes.map(({ name }) => name)).toEqual(['c1', 'a1', 'b2']);
    expect(list.childNodes[1]).toBe(a);
    show();
    expect(list.childNodes).toEqual([]);
  });

  it('draws all when the page was drawn anew under it', () => {
    const draw = createKeyedDrawing();
    draw(container() as unknown as Element, [part('a', '1')]);
    const other = container();
    draw(other as unknown as Element, [part('a', '1')]);
    expect(other.childNodes.map(({ name }) => name)).toEqual(['a1']);
  });
});
