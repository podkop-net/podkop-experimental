type HtmlTag = keyof HTMLElementTagNameMap;

type HtmlElement<T extends HtmlTag> = HTMLElementTagNameMap[T];

// dom.attr of LuCI: a function listens to the event of its name, null leaves the attribute out, and
// anything else goes in by setAttribute
type HtmlAttributes<T extends HtmlTag = 'div'> = Partial<
  Omit<
    HtmlElement<T>,
    'style' | 'children' | 'click' | 'disabled' | 'checked' | 'title'
  > & {
    style?: string | Partial<CSSStyleDeclaration>;
    class?: string;
    onclick?: (event: MouseEvent) => void;
    click?: (event: Event) => void;
    change?: (event: Event) => void;
    input?: (event: Event) => void;
    keydown?: (event: KeyboardEvent) => void;
    disabled?: boolean | string | null;
    checked?: string | null;
    title?: string | null;
    'aria-live'?: string;
    'aria-expanded'?: string;
    'aria-controls'?: string;
    'aria-haspopup'?: string;
  }
> & { [key: `data-${string}`]: string };

declare global {
  const fs: {
    exec(
      command: string,
      args?: string[],
      env?: Record<string, string>,
    ): Promise<{
      stdout: string;
      stderr: string;
      code?: number;
    }>;
  };

  const rpc: {
    declare: <T>(options: {
      object: string;
      method: string;
      params?: string[];
      nobatch?: boolean;
    }) => (...args: unknown[]) => Promise<T>;
  };

  const E: <T extends HtmlTag>(
    type: T,
    attr?: HtmlAttributes<T> | null,
    children?: (Node | string)[] | Node | string,
  ) => HTMLElementTagNameMap[T];

  const uci: {
    load: (packages: string | string[]) => Promise<string>;
    // sync: the sections of a loaded configuration, staged changes included
    sections: (
      conf: string,
      type?: string,
    ) => Array<Record<string, unknown> & { '.name': string; '.type': string }>;
    get: (conf: string, sid: string, opt?: string) => unknown;
    // the changes staged in this login and not applied, by configuration (ubus uci changes)
    changes: () => Promise<Record<string, unknown[]>>;
  };

  const _ = (_key: string) => string;

  const L: {
    env: {
      sessionid: string;
      ubuspath: string;
      // the folder of the theme, /luci-static/bootstrap
      media?: string;
    };
    // the address of a page of LuCI by its path
    url: (...parts: string[]) => string;
    dom: {
      // the class (an option, a section, a map) an element or the nearest one above it belongs to
      findClassInstance: <T>(node: Node) => T | null;
    };
  };

  const ui = {
    // the only window of the page: what it held before is replaced
    showModal: (
      _title: string | string[],
      _content: Node | (Node | string)[],
    ) => undefined,
    hideModal: () => undefined,
    addNotification: (
      _title: string,
      _children: HtmlElement | HtmlElement[],
      _className?: string,
    ) => undefined,
  };
}

export {};
