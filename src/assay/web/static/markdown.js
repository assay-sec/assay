// A small, safe Markdown renderer (web-ux door 1, criteria 16 to 18). It builds every node with
// createElement and textContent: no HTML string, no link element, no image, no event attribute.
// Subset: headings (# to ###), lists (-, *, 1.; at most 3 levels), fenced code blocks (the language
// is shown as text), inline code, bold, italic and paragraphs. A link [name](url) is shown as the
// text "name (url)". Anything it does not understand, or that is too big, stays plain text.
import { t } from './i18n.js';

export const MAX_MARKDOWN_CHARS = 30000;
export const MAX_CODE_LINES = 2000;
export const MAX_LIST_LEVELS = 3;
export const MAX_INLINE_CHARS = 5000;
export const CUT_KEY = 'code_cut'; // the text comes from the language table (i18n.js)

const FENCE = /^```\s*([A-Za-z0-9_+#.-]{0,30})\s*$/;
const HEADING = /^(#{1,3})\s+(.*)$/;
const ITEM = /^(\s*)([-*]|\d+\.)\s+(.*)$/;
const LINK = /^\[([^\]\n]*)\]\(([^)\s]*)\)/;

// Inline spans: [{t: 'text'|'code'|'strong'|'em', v: string | spans}]
export function parseInline(text, depth = 0) {
  if (text.length > MAX_INLINE_CHARS) return [{ t: 'text', v: text }];
  const out = [];
  let buffer = '';
  const flush = () => {
    if (buffer) out.push({ t: 'text', v: buffer });
    buffer = '';
  };
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '`') {
      const end = text.indexOf('`', i + 1);
      if (end > i + 1) {
        flush();
        out.push({ t: 'code', v: text.slice(i + 1, end) });
        i = end + 1;
        continue;
      }
    } else if (c === '*' && depth < MAX_LIST_LEVELS) {
      const bold = text.startsWith('**', i);
      const mark = bold ? '**' : '*';
      const end = text.indexOf(mark, i + mark.length);
      if (end > i + mark.length) {
        flush();
        out.push({ t: bold ? 'strong' : 'em', v: parseInline(text.slice(i + mark.length, end), depth + 1) });
        i = end + mark.length;
        continue;
      }
    } else if (c === '[') {
      const m = LINK.exec(text.slice(i, i + 2000));
      if (m) {
        buffer += m[2] ? m[1] + ' (' + m[2] + ')' : m[1];
        i += m[0].length;
        continue;
      }
    }
    buffer += c;
    i += 1;
  }
  flush();
  return out;
}

// Blocks: heading, para, code (lang, lines, cut), list (ordered, items with level).
export function parseBlocks(source) {
  const text = source.length > MAX_MARKDOWN_CHARS ? source.slice(0, MAX_MARKDOWN_CHARS) : source;
  const rest = source.length > MAX_MARKDOWN_CHARS ? source.slice(MAX_MARKDOWN_CHARS) : '';
  const lines = text.split('\n');
  const blocks = [];
  let para = [];
  const flushPara = () => {
    if (para.length) blocks.push({ t: 'para', v: para.join('\n') });
    para = [];
  };
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const fence = FENCE.exec(line);
    if (fence) {
      let j = i + 1;
      while (j < lines.length && !/^```\s*$/.test(lines[j])) j += 1;
      if (j >= lines.length) {
        // unclosed fence: the rest is plain text
        flushPara();
        blocks.push({ t: 'plain', v: lines.slice(i).join('\n') });
        i = lines.length;
        break;
      }
      flushPara();
      const body = lines.slice(i + 1, j);
      const cut = body.length > MAX_CODE_LINES;
      blocks.push({ t: 'code', lang: fence[1], lines: cut ? body.slice(0, MAX_CODE_LINES) : body, cut });
      i = j + 1;
      continue;
    }
    const heading = HEADING.exec(line);
    if (heading) {
      flushPara();
      blocks.push({ t: 'heading', level: heading[1].length, v: heading[2] });
      i += 1;
      continue;
    }
    if (ITEM.test(line)) {
      flushPara();
      const items = [];
      while (i < lines.length && ITEM.test(lines[i])) {
        const m = ITEM.exec(lines[i]);
        const level = Math.floor(m[1].replace(/\t/g, '  ').length / 2);
        if (level >= MAX_LIST_LEVELS) {
          items.push({ level: MAX_LIST_LEVELS - 1, ordered: false, plain: true, v: lines[i].trim() });
        } else {
          items.push({ level, ordered: /\d/.test(m[2]), plain: false, v: m[3] });
        }
        i += 1;
      }
      blocks.push({ t: 'list', items });
      continue;
    }
    if (!line.trim()) {
      flushPara();
    } else {
      para.push(line);
    }
    i += 1;
  }
  flushPara();
  if (rest) blocks.push({ t: 'plain', v: rest });
  return blocks;
}

function make(doc, tag, cls, text) {
  const e = doc.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}

function appendInline(doc, parent, spans) {
  for (const s of spans) {
    if (s.t === 'text') parent.appendChild(doc.createTextNode(s.v));
    else if (s.t === 'code') parent.appendChild(make(doc, 'code', null, s.v));
    else parent.appendChild(appendInline(doc, make(doc, s.t), s.v));
  }
  return parent;
}

function renderList(doc, block) {
  // levels nest like the indentation; a deeper item opens a child list inside the last item
  const root = make(doc, block.items[0].ordered ? 'ol' : 'ul');
  const stack = [{ level: block.items[0].level, list: root }];
  let last = null;
  for (const item of block.items) {
    while (stack.length > 1 && item.level < stack[stack.length - 1].level) stack.pop();
    if (item.level > stack[stack.length - 1].level && last) {
      const child = make(doc, item.ordered ? 'ol' : 'ul');
      last.appendChild(child);
      stack.push({ level: item.level, list: child });
    }
    const li = make(doc, 'li');
    if (item.plain) li.appendChild(doc.createTextNode(item.v));
    else appendInline(doc, li, parseInline(item.v));
    stack[stack.length - 1].list.appendChild(li);
    last = li;
  }
  return root;
}

// The DOM for `text`; `doc` is the document (a stand-in in tests).
export function renderMarkdown(text, doc = document) {
  const root = make(doc, 'div', 'md');
  let blocks;
  try {
    blocks = parseBlocks(String(text === undefined || text === null ? '' : text));
  } catch (e) {
    root.appendChild(make(doc, 'p', null, String(text)));
    return root;
  }
  for (const b of blocks) {
    if (b.t === 'heading') {
      appendInline(doc, root.appendChild(make(doc, 'h' + b.level)), parseInline(b.v));
    } else if (b.t === 'para') {
      appendInline(doc, root.appendChild(make(doc, 'p')), parseInline(b.v));
    } else if (b.t === 'plain') {
      root.appendChild(make(doc, 'p', 'plain', b.v));
    } else if (b.t === 'code') {
      if (b.lang) root.appendChild(make(doc, 'div', 'code-lang', b.lang));
      const pre = make(doc, 'pre');
      pre.appendChild(make(doc, 'code', null, b.lines.join('\n') + (b.cut ? '\n' + t(CUT_KEY) : '')));
      root.appendChild(pre);
    } else if (b.t === 'list') {
      root.appendChild(renderList(doc, b));
    }
  }
  return root;
}
