#!/usr/bin/env node
/* oxlint-disable no-console -- this is a command line tool */
import { randomBytes } from 'node:crypto';

import { CLIENT_ID_PATTERN, deriveClientSecret } from './core/index.js';

const USAGE = `secure-envelope <command>

  master-key               Print a new random master key (put it in SECURE_ENVELOPE_MASTER_KEY)
  client-secret <clientId> Print the client secret for an id (reads SECURE_ENVELOPE_MASTER_KEY
                           from the environment or ./.env)
`;

function fail(message: string): never {
  console.error(message);
  process.exit(1);
}

const [command, argument] = process.argv.slice(2);

if (command === 'master-key') {
  console.log(randomBytes(32).toString('base64url'));
} else if (command === 'client-secret') {
  if (argument === undefined || !CLIENT_ID_PATTERN.test(argument)) {
    fail('Client id must be 1-64 characters: letters, digits, _ . -');
  }
  try {
    process.loadEnvFile('.env');
  } catch {
    // no .env file: rely on the real environment
  }
  const masterKey = process.env['SECURE_ENVELOPE_MASTER_KEY'];
  if (masterKey === undefined || masterKey.length < 32) {
    fail('SECURE_ENVELOPE_MASTER_KEY is missing or shorter than 32 characters.');
  }
  console.log(deriveClientSecret(masterKey, argument));
} else {
  fail(USAGE);
}
