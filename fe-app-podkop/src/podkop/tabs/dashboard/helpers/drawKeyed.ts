export interface KeyedPart {
  id: string;
  // what the part is drawn from: with the same key the node on the page stays
  key: string;
  draw: () => Node;
}

// createKeyedDrawing draws a list of parts into a container and draws anew only those whose key
// changed: the state of the rules comes every few seconds, and a rebuild of a block takes the
// pointer, the focus and the selected text from it.
export function createKeyedDrawing() {
  let drawn: { id: string; key: string; node: Node }[] = [];
  return (container: Element, parts: KeyedPart[]) => {
    // LuCI drew the page again (a save): what was drawn is not on it
    const here = drawn.every(({ node }) => node.parentNode === container);
    const last = new Map(here ? drawn.map((part) => [part.id, part]) : []);
    const next = parts.map(({ id, key, draw }) => {
      const old = last.get(id);
      return old?.key === key ? old : { id, key, node: draw() };
    });
    const sameList =
      here &&
      next.length === drawn.length &&
      container.childNodes.length === drawn.length &&
      next.every((part, i) => part.id === drawn[i].id);
    if (sameList) {
      next.forEach((part, i) => {
        if (part.node !== drawn[i].node)
          container.replaceChild(part.node, drawn[i].node);
      });
    } else {
      container.replaceChildren(...next.map(({ node }) => node));
    }
    drawn = next;
  };
}
