// web-ux S2 (checks C16 to C18): markdown.js against a stand-in document that records every
// property the renderer sets, so a forbidden one (href, src, innerHTML, on*) fails the test.
import test from 'node:test';
import assert from 'node:assert/strict';

import { MAX_CODE_LINES, parseInline, renderMarkdown } from '../../src/assay/web/static/markdown.js';
import { setStrings } from '../../src/assay/web/static/i18n.js';

setStrings({ code_cut: '(cut)' });
const CUT = '(cut)';

const assigned = new Set();

function makeNode(tag) {
  const node = {
    tag, className: '', children: [], text: null,
    appendChild(child) { this.children.push(child); return child; },
  };
  return new Proxy(node, {
    set(target, prop, value) {
      assigned.add(String(prop));
      if (prop === 'textContent') {
        target.children = [];
        target.text = String(value);
        return true;
      }
      target[prop] = value;
      return true;
    },
  });
}

const doc = {
  createElement: (tag) => makeNode(tag),
  createTextNode: (text) => ({ tag: '#text', text: String(text), children: [] }),
};

function walk(node, visit) {
  visit(node);
  for (const c of node.children) walk(c, visit);
}

function all(node, tag) {
  const found = [];
  walk(node, (n) => { if (n.tag === tag) found.push(n); });
  return found;
}

function textOf(node) {
  let out = '';
  walk(node, (n) => { if (n.text !== null && n.text !== undefined) out += n.text; });
  return out;
}

function render(text) {
  assigned.clear();
  return renderMarkdown(text, doc);
}

test('markdown renders the subset and shows links as text', () => {
  const root = render('# Title\n\n## Two\n\n### Three\n\nText with **risco** em `app.py` and *tilt*.\n\n'
    + '- a\n- b\n\n* c\n* d\n\n1. one\n2. two\n\n```python\nprint(1)\n```\n');
  assert.deepEqual([1, 2, 3].map((n) => all(root, 'h' + n).length), [1, 1, 1]);
  assert.equal(all(root, 'strong').length, 1);
  assert.equal(textOf(all(root, 'strong')[0]), 'risco');
  assert.equal(all(root, 'em').length, 1);
  assert.equal(all(root, 'ul').length, 2);
  assert.equal(all(root, 'ol').length, 1);
  assert.equal(all(root, 'li').length, 6);
  const codes = all(root, 'code');
  assert.equal(codes.length, 2); // the inline span and the fenced block
  assert.equal(textOf(codes[0]), 'app.py');
  assert.equal(textOf(codes[1]), 'print(1)');
  const lang = root.children.find((c) => c.className === 'code-lang');
  assert.equal(lang.text, 'python');
  // a link is text: "name (url)", no <a>, no href assigned
  const link = render('[doc](javascript:alert(1))');
  assert.equal(textOf(link).trim(), 'doc (javascript:alert(1))');
  assert.equal(all(link, 'a').length, 0);
  assert.equal(assigned.has('href'), false);
  const one = render('**risco** em `app.py`');
  assert.equal(all(one, 'strong').length, 1);
  assert.equal(all(one, 'code').length, 1);
});

test('markdown hostile html is text', () => {
  for (const hostile of ['<img src=x onerror=alert(1)>', '<script>alert(1)</script>', '<a href="x">y</a>']) {
    const root = render(hostile);
    assert.equal(textOf(root).trim(), hostile);
    for (const tag of ['img', 'script', 'a']) assert.equal(all(root, tag).length, 0, tag);
    for (const bad of ['innerHTML', 'outerHTML', 'href', 'src', 'srcdoc', 'onerror', 'onclick', 'style']) {
      assert.equal(assigned.has(bad), false, bad);
    }
  }
  const inCode = render('```\n<img src=x onerror=alert(1)>\n```');
  assert.equal(all(inCode, 'img').length, 0);
});

test('markdown malformed and limits', () => {
  // an unclosed fence: the rest is plain text, nothing throws
  const open = render('before\n\n```js\nconst x = 1;\nno end');
  assert.ok(textOf(open).includes('const x = 1;'));
  assert.equal(all(open, 'pre').length, 0);
  // unclosed backtick, bold and bracket stay literal
  assert.equal(textOf(render('a `b and **c and [d](')).trim(), 'a `b and **c and [d](');
  assert.deepEqual(parseInline('`').map((s) => s.t), ['text']);
  // a list nested above 3 levels: the deepest lines become plain items, nothing is lost
  const nested = render('- a\n  - b\n    - c\n      - d\n        - e');
  assert.equal(all(nested, 'li').length, 5);
  assert.ok(textOf(nested).includes('e'));
  assert.ok(all(nested, 'ul').length <= 3);
  // 100 000 characters render without throwing, as text after the limit
  const big = 'word '.repeat(20000);
  const started = Date.now();
  const long = render(big);
  assert.ok(Date.now() - started < 2000);
  assert.ok(textOf(long).replace(/\s+/g, ' ').length > 90000);
  const stars = render('*'.repeat(100000));
  assert.ok(textOf(stars).length > 90000);
  // a code block above 2 000 lines is cut
  const lines = Array.from({ length: MAX_CODE_LINES + 500 }, (_, i) => 'l' + i).join('\n');
  const cut = render('```\n' + lines + '\n```');
  const code = textOf(all(cut, 'code')[0]);
  assert.ok(code.endsWith(CUT));
  assert.equal(code.split('\n').length, MAX_CODE_LINES + 1);
  assert.ok(!code.includes('l' + MAX_CODE_LINES));
  // null and non-strings are text too
  assert.equal(textOf(render(null)), '');
});
