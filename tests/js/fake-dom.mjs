// A small DOM for the Node tests of the views: elements with attributes, children, classes, text
// and listeners, enough to run the real `charts.js`, `table-view.js` and `chat-empty.js` and read
// what they built. It is not a browser: layout (widths, heights) is a fixed number.

class FakeText {
  constructor(text) {
    this.nodeType = 3;
    this.data = String(text);
    this.parentNode = null;
  }

  get textContent() {
    return this.data;
  }
}

export class FakeElement {
  constructor(tag, ns = null) {
    this.nodeType = 1;
    this.tagName = ns ? tag : tag.toUpperCase();
    this.localName = tag;
    this.namespaceURI = ns;
    this.attrs = new Map();
    this.children = [];
    this.parentNode = null;
    this.listeners = new Map();
    this.dataset = {};
    this.clientWidth = 640;
    this.clientHeight = 400;
    this.scrollTop = 0;
    this.hidden = false;
    const el = this;
    this.classList = {
      add: (...names) => el.setAttribute('class', Array.from(new Set(el.classes().concat(names))).join(' ')),
      remove: (...names) => el.setAttribute('class', el.classes().filter((c) => !names.includes(c)).join(' ')),
      contains: (name) => el.classes().includes(name),
      toggle: (name, force) => {
        const on = force === undefined ? !el.classes().includes(name) : Boolean(force);
        if (on) el.classList.add(name);
        else el.classList.remove(name);
        return on;
      },
    };
  }

  classes() {
    return (this.attrs.get('class') || '').split(/\s+/).filter(Boolean);
  }

  get className() {
    return this.attrs.get('class') || '';
  }

  set className(value) {
    this.attrs.set('class', String(value));
  }

  setAttribute(name, value) {
    this.attrs.set(name, String(value));
  }

  getAttribute(name) {
    return this.attrs.has(name) ? this.attrs.get(name) : null;
  }

  removeAttribute(name) {
    this.attrs.delete(name);
  }

  get firstChild() {
    return this.children[0] || null;
  }

  get isConnected() {
    return true;
  }

  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  insertBefore(child, ref) {
    child.parentNode = this;
    const at = ref ? this.children.indexOf(ref) : -1;
    if (at < 0) this.children.push(child);
    else this.children.splice(at, 0, child);
    return child;
  }

  removeChild(child) {
    this.children.splice(this.children.indexOf(child), 1);
    child.parentNode = null;
    return child;
  }

  get textContent() {
    return this.children.map((c) => c.textContent).join('');
  }

  set textContent(value) {
    this.children = [];
    if (value !== '' && value !== null && value !== undefined) this.appendChild(new FakeText(value));
  }

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }

  removeEventListener(type, fn) {
    const list = this.listeners.get(type) || [];
    this.listeners.set(type, list.filter((f) => f !== fn));
  }

  dispatch(type, event = {}) {
    for (const fn of this.listeners.get(type) || []) fn(Object.assign({ target: this, preventDefault() {}, stopPropagation() {} }, event));
  }

  click() {
    this.dispatch('click');
  }

  getBoundingClientRect() {
    return { left: 0, top: 0, width: this.clientWidth, height: this.clientHeight };
  }

  focus() {
    globalThis.document.activeElement = this;
  }

  // every descendant element for which `test(el)` is true, depth first
  findAll(test, out = []) {
    for (const child of this.children) {
      if (child.nodeType !== 1) continue;
      if (test(child)) out.push(child);
      child.findAll(test, out);
    }
    return out;
  }

  // A small querySelectorAll: descendant chains of `.class` tokens with an optional `[attr]`.
  querySelectorAll(selector) {
    const steps = selector.trim().split(/\s+/).map((step) => ({
      classes: (step.match(/\.[\w-]+/g) || []).map((c) => c.slice(1)),
      attr: (step.match(/\[([\w-]+)\]/) || [])[1] || null,
    }));
    const match = (el, step) => step.classes.every((c) => el.classes().includes(c)) && (!step.attr || el.attrs.has(step.attr));
    const out = [];
    const walk = (el, depth) => {
      for (const child of el.children) {
        if (child.nodeType !== 1) continue;
        let next = depth;
        if (match(child, steps[depth])) {
          if (depth === steps.length - 1) out.push(child);
          else next = depth + 1;
        }
        walk(child, next);
      }
    };
    walk(this, 0);
    return out;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }

  byClass(name) {
    return this.findAll((el) => el.classes().includes(name));
  }

  byTag(tag) {
    return this.findAll((el) => el.localName === tag);
  }
}

// Installs `document` and a few globals the views read. Returns the root to hang views on.
export function installDom() {
  const doc = {
    activeElement: null,
    createElement: (tag) => new FakeElement(tag),
    createElementNS: (ns, tag) => new FakeElement(tag, ns),
    createTextNode: (text) => new FakeText(text),
    addEventListener() {},
    removeEventListener() {},
  };
  globalThis.document = doc;
  globalThis.window = {
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener() {},
    removeEventListener() {},
  };
  globalThis.requestAnimationFrame = (fn) => { fn(); return 1; };
  return new FakeElement('div');
}
