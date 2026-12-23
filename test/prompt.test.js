import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { createPrompter } from '../src/prompt.js';

/** A stand-in for a terminal that records what was shown and every mode change. */
const fakeTerminal = () => {
  const modes = [];
  const input = Object.assign(new PassThrough(), {
    isTTY: true,
    setRawMode: (raw) => modes.push(raw),
  });
  const output = new PassThrough();
  const shown = [];
  output.on('data', (chunk) => shown.push(chunk.toString()));
  return { input, modes, screen: () => shown.join(''), prompter: createPrompter({ input, output }) };
};

test('a hidden answer is read without being shown, then the terminal is restored', async () => {
  const { input, modes, screen, prompter } = fakeTerminal();
  assert.equal(prompter.interactive, true);
  const answer = prompter.ask('Passphrase: ');
  assert.deepEqual(modes, [true]);
  for (const key of 's3cret\r') input.write(key);
  assert.equal(await answer, 's3cret');
  assert.equal(screen(), 'Passphrase: \n');
  assert.deepEqual(modes, [true, false]);
  assert.equal(input.isPaused(), true);
  assert.equal(input.listenerCount('data'), 0);
  prompter.close();
});

test('editing keys change the answer and other keys are ignored', async () => {
  const { input, prompter } = fakeTerminal();
  const answers = {
    'abc\u007f\bd\r': 'ad',
    '\u007fa\r': 'a',
    'ab🔑\u007fc\r': 'abc',
    'wrong\u0015right\r': 'right',
    'a\u001b[A\u001b[3~\u001bOHb\tc\r': 'abc',
  };
  for (const [keys, expected] of Object.entries(answers)) {
    const answer = prompter.ask('? ');
    input.write(keys);
    assert.equal(await answer, expected, JSON.stringify(keys));
  }
});

test('lines pasted together answer the following questions', async () => {
  const { input, screen, modes, prompter } = fakeTerminal();
  const first = prompter.ask('1: ');
  input.write('one\rtwo\r\nthree\nfo');
  assert.equal(await first, 'one');
  assert.equal(await prompter.ask('2: '), 'two');
  assert.equal(await prompter.ask('3: '), 'three');
  const fourth = prompter.ask('4: ');
  input.write('ur\r');
  assert.equal(await fourth, 'four');
  assert.equal(screen(), '1: \n2: \n3: \n4: \n');
  assert.equal(modes.at(-1), false);
});

test('input that arrives between two questions is kept', async () => {
  const { input, prompter } = fakeTerminal();
  const first = prompter.ask('1: ');
  input.write('one\r');
  await first;
  input.write('two\r');
  assert.equal(await prompter.ask('2: '), 'two');
});

test('Ctrl-C and Ctrl-D cancel and restore the terminal', async () => {
  for (const key of ['\u0003', '\u0004']) {
    const { input, modes, screen, prompter } = fakeTerminal();
    const answer = prompter.ask('? ');
    input.write(`half${key}rest\r`);
    await assert.rejects(answer, { code: 'CANCELLED', message: 'Cancelled' });
    assert.deepEqual(modes, [true, false]);
    assert.equal(screen(), '? \n');
  }
});

test('a terminal that closes or fails cancels the question', async () => {
  const closing = fakeTerminal();
  const answer = closing.prompter.ask('? ');
  closing.input.end('half');
  await assert.rejects(answer, { code: 'CANCELLED' });
  await assert.rejects(closing.prompter.ask('again: '), { code: 'CANCELLED' });
  assert.equal(closing.modes.at(-1), false);

  const failing = fakeTerminal();
  const pending = failing.prompter.ask('? ');
  failing.input.emit('error', new Error('EIO'));
  await assert.rejects(pending, { code: 'CANCELLED' });
  assert.equal(failing.modes.at(-1), false);
});

test('a pipe gives one line per question and then runs out', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const prompter = createPrompter({ input, output });
  input.end('one\r\ntwo\n');
  assert.equal(prompter.interactive, false);
  assert.equal(await prompter.ask('1: '), 'one');
  assert.equal(await prompter.ask('2: '), 'two');
  await assert.rejects(prompter.ask('3: '), { code: 'NO_INPUT' });
  assert.equal(output.read(), null);
  prompter.close();
});
