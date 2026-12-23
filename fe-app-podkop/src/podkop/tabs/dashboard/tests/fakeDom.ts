import { vi } from 'vitest';
import { FakeNode } from '../../../tests/viewHarness';

// The part of the DOM the window of a server uses, on the nodes of the harness of the views: a tree
// under document.body, the focus, and the one window of LuCI (ui.js: showModal puts its title and content
// into #modal_overlay and takes the focus, hideModal only hides it).
class Element extends FakeNode {
  get isConnected(): boolean {
    return pathOf(this).includes(body);
  }
  get className() {
    return String(this.attrs.class ?? '');
  }
  get id() {
    return this.attrs.id;
  }
  get childNodes() {
    return this.children;
  }
  get value() {
    return this.attrs.value;
  }
  set value(value: unknown) {
    this.attrs.value = value;
  }
  get type() {
    return this.attrs.type;
  }
  get disabled() {
    return this.attrs.disabled != null;
  }
  get checked() {
    return this.attrs.checked === 'checked';
  }
  hasAttribute(name: string) {
    return this.attrs[name] != null;
  }
  contains(node: FakeNode | null): boolean {
    return node === this || (!!node && this.contains(node.parentNode));
  }
  replaceChild(next: FakeNode, old: FakeNode) {
    this.children[this.children.indexOf(old)] = next;
    next.parentNode = this;
    old.parentNode = null;
    if ((old as Element).contains(focused)) focused = body;
  }
  replaceChildren(...children: unknown[]) {
    this.elements.forEach((child) => {
      child.parentNode = null;
      if ((child as Element).contains(focused)) focused = body;
    });
    super.replaceChildren(...children);
  }
  querySelectorAll(selector: string): FakeNode[] {
    const found = selector
      .split(', ')
      .flatMap((one) => super.querySelectorAll(one));
    // in the order of the document
    return this.descendants.filter((node) => found.includes(node));
  }
  // where the browser laid it out: under everything before it
  getBoundingClientRect() {
    const before = body.descendants.indexOf(this);
    return { top: before * 20, left: 0 };
  }
  focus = () => {
    [focused] = pathOf(this);
  };
  press = () => {
    if (this.attrs.disabled) return;
    pathOf(this).forEach((node) =>
      (node.attrs.click as ((event: unknown) => void) | undefined)?.({
        currentTarget: node,
        timeStamp: performance.now(),
      }),
    );
  };
}

// the node and all it is in
function pathOf(node: FakeNode): FakeNode[] {
  return [node, ...(node.parentNode ? pathOf(node.parentNode) : [])];
}

let body: Element;
let focused: FakeNode;

// fakeDom puts E, document and ui in place for a test
export function fakeDom() {
  const classes = new Set<string>();
  body = new Element('body');
  focused = body;
  const overlay = new Element('div', { class: 'overlay' });
  const modal = new Element('div', { class: 'modal' });
  overlay.appendChild(modal);
  body.appendChild(overlay);
  vi.stubGlobal(
    'E',
    (tag: string, attrs?: Record<string, unknown>, children?: unknown) =>
      new Element(tag, attrs, children),
  );
  vi.stubGlobal('document', {
    body: Object.assign(body, {
      classList: { contains: (name: string) => classes.has(name) },
    }),
    get activeElement() {
      return focused;
    },
    createTextNode: () => new Element('text'),
    getElementById: (id: string) => body.querySelector(`[id="${id}"]`),
    querySelector: (selector: string) =>
      body.querySelector(selector.replace('#modal_overlay', '.overlay')),
    querySelectorAll: (selector: string) => body.querySelectorAll(selector),
  });
  const ui = {
    showModal: (title: unknown, content: unknown[]) => {
      modal.replaceChildren(new Element('h4', {}, title), ...content);
      classes.add('modal-overlay-active');
      focused = modal;
    },
    hideModal: () => {
      classes.delete('modal-overlay-active');
    },
  };
  vi.stubGlobal('ui', ui);
  return {
    body,
    modal,
    ui,
    shown: () => classes.has('modal-overlay-active'),
    focused: () => focused as Element,
    find: (name: string) => modal.querySelector(`.${name}`) as Element | null,
    // Tab: the browser goes to the next control of the page, which this tree does not know; what is told
    // is whether a handler took the key
    tab: (shiftKey = false) => {
      let taken = false;
      pathOf(focused).forEach((node) =>
        (node.attrs.keydown as ((event: unknown) => void) | undefined)?.({
          key: 'Tab',
          shiftKey,
          currentTarget: node,
          preventDefault: () => (taken = true),
        }),
      );
      return taken;
    },
    // Escape: LuCI presses the first button of a block of the class right or button-row, while the
    // focus is in the window
    escape: () => {
      if (!modal.contains(focused)) return;
      const [button] = modal
        .querySelectorAll('.right > button')
        .concat(modal.querySelectorAll('.button-row > .btn'));
      (button as Element | undefined)?.press();
    },
  };
}
