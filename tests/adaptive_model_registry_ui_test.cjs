'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

class Element {
  constructor(tag, text = '') {
    this.tag = tag;
    this.textContent = text;
    this.children = [];
    this.value = '';
  }
  append(...children) {
    this.children.push(...children);
    if (this.tag === 'select' && !this.value && children[0]) this.value = children[0].value;
  }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this[name] = value; }
}

function find(node, predicate) {
  if (predicate(node)) return node;
  for (const child of node.children) {
    const found = find(child, predicate);
    if (found) return found;
  }
  return null;
}

async function main() {
  const source = fs.readFileSync(path.join(__dirname, '..', 'ui', 'modules', 'ux-overhaul.js'), 'utf8');
  const start = source.indexOf('async function adaptiveModelRegistrySettings(parent){');
  const end = source.indexOf('\n async function jarvisControlPage(root){', start);
  assert.ok(start >= 0 && end > start, 'adaptive registry panel must be present');
  let response = {model: 'eligible-model', live_artifact_verified: true};
  const calls = [];
  const context = {
    el: (tag, text) => new Element(tag, text),
    card: () => new Element('section'),
    statusBadge: () => new Element('span'),
    button: (text, action) => Object.assign(new Element('button', text), {action}),
    request: async (url, body) => {
      calls.push({url, body});
      if (!body) return {models: [{model: 'eligible-model', state: 'validated'}], providers: []};
      if (response instanceof Error) throw response;
      return response;
    },
    window: {confirm: () => true},
  };
  const panel = vm.runInNewContext('(' + source.slice(start, end) + ')', context);
  const root = new Element('div');
  await panel(root);
  const check = find(root, node => node.textContent === 'Check eligible model');
  assert.ok(check);
  await check.action();
  assert.deepEqual(JSON.parse(JSON.stringify(calls[1].body)), {action: 'select', capability: 'diagnosis'});
  assert.ok(find(root, node => node.textContent === 'Eligible model: eligible-model. Live artifact identity verified for the configured deployment. This check does not change the active selection.'));
  response = {model: null};
  await check.action();
  assert.ok(find(root, node => node.textContent === 'No eligible model found; this check does not change the active selection.'));
  response = new Error('offline');
  await check.action();
  assert.ok(find(root, node => node.textContent === 'Eligibility check failed: offline'));
  assert.equal(check.disabled, false);
}

main().catch(error => { console.error(error); process.exitCode = 1; });
