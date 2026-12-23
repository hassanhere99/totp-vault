import { createInterface } from 'node:readline';

// Arrow keys and the like arrive as escape sequences, which are not typed text.
const ESCAPES = /\x1b(?:\[[0-?]*[ -/]*[@-~]|O.|[^[O\r\n])?/g;

const fault = (code, message) => Object.assign(new Error(message), { code });

/**
 * Reads lines from a terminal without showing them. One read can hold several
 * lines (a paste), so what follows the Enter is kept for the next question.
 */
const createHiddenReader = (input, output) => {
  let pending = [];
  let previous = '';
  input.setEncoding('utf8');

  return (question) =>
    new Promise((resolve, reject) => {
      let typed = [];

      const finish = (settle, value) => {
        input.off('data', onData);
        input.off('end', onClose);
        input.off('error', onClose);
        input.setRawMode(false);
        input.pause();
        output.write('\n');
        settle(value);
      };
      const cancel = () => {
        pending = [];
        finish(reject, fault('CANCELLED', 'Cancelled'));
      };
      /** True once the question has been answered or cancelled. */
      const consume = () => {
        while (pending.length > 0) {
          const key = pending.shift();
          const afterReturn = previous === '\r';
          previous = key;
          if (key === '\n' && afterReturn) continue;
          if (key === '\r' || key === '\n') {
            finish(resolve, typed.join(''));
            return true;
          }
          // Ctrl-C and Ctrl-D: raw mode delivers them as characters, not signals.
          if (key === '\u0003' || key === '\u0004') {
            cancel();
            return true;
          }
          if (key === '\u007f' || key === '\b') typed.pop();
          else if (key === '\u0015') typed = [];
          else if (key >= ' ') typed.push(key);
        }
        return false;
      };
      const onData = (chunk) => {
        pending.push(...chunk.replace(ESCAPES, ''));
        consume();
      };
      // A closed terminal must not leave the question waiting for ever.
      const onClose = () => cancel();

      output.write(question);
      input.setRawMode(true);
      if (consume()) return;
      if (input.readableEnded) {
        cancel();
        return;
      }
      input.on('data', onData);
      input.on('end', onClose);
      input.on('error', onClose);
      input.resume();
    });
};

/**
 * Asks for secrets on a terminal, or takes one line per question from a pipe.
 * Secrets never come from arguments: those end up in shell history and `ps`.
 */
export const createPrompter = ({ input = process.stdin, output = process.stderr } = {}) => {
  if (input.isTTY) {
    return { interactive: true, ask: createHiddenReader(input, output), close: () => {} };
  }
  const reader = createInterface({ input, crlfDelay: Infinity });
  const lines = reader[Symbol.asyncIterator]();
  return {
    interactive: false,
    ask: async () => {
      const { value, done } = await lines.next();
      if (done) throw fault('NO_INPUT', 'Expected more input');
      return value;
    },
    close: () => reader.close(),
  };
};
