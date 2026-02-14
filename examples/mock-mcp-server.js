#!/usr/bin/env node

const readline = require('readline');

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout,
  terminal: false,
});

rl.on('line', (line) => {
  if (!line.trim()) return;

  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }

  if (msg.method) {
    const response = {
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        echoed_method: msg.method,
        ok: true,
      },
    };
    process.stdout.write(JSON.stringify(response) + '\n');
  }
});
