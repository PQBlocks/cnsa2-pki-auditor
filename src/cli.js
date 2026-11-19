'use strict';

const fs = require('node:fs');
const { auditEstate } = require('./audit-estate');
const { getAdapter } = require('./adapters/index.js');

const USAGE = `Usage: cnsa2-pki-audit scan <path> --deadline <date> [--profile <p>] [--max-files N] [--scan-date <date>] [--format <fmt>]

Options:
  --deadline <date>        Required deadline (ISO YYYY-MM-DD or Date)
  --profile <p>            Optional profile name (default: cnsa2.0)
  --max-files N            Optional max files cap (must be positive integer)
  --scan-date <date>       Optional scan date (ISO YYYY-MM-DD, default: today)
  --format <fmt>           Output format (text, json, sarif or cbom; default: text)
`;

function parseArgs(argv) {
  const flags = {};
  const positionals = [];
  let i = 0;
  while (i < argv.length) {
    const a = argv[i];
    if (a === '--deadline' || a === '--profile' || a === '--max-files' || a === '--scan-date' || a === '--format') {
      const val = argv[i + 1];
      if (val === undefined || val.startsWith('--')) {
        return { error: `option ${a} requires a value` };
      }
      flags[a.slice(2)] = val;
      i += 2;
      continue;
    }
    positionals.push(a);
    i += 1;
  }
  return { command: positionals[0], positionals: positionals.slice(1), flags };
}

function exitCodeForError(err) {
  const msg = String(err && err.message ? err.message : err);
  // §1.8/E19: the --max-files cap is a resource/usage error (exit 2) and must
  // be matched before the E_TYPE/E_SIZE code mapping.
  if (/exceeds --max-files/.test(msg) || /timeout/.test(msg)) return 2;
  if (err && err.code === 'E_TYPE') return 1;
  return 1;
}

async function runCli(argv, io = {}) {
  const stdout = io.stdout || process.stdout;
  const stderr = io.stderr || process.stderr;

  const parsed = parseArgs(argv);
  if (parsed.error) {
    process.stderr.write(`usage error: ${parsed.error}\n`);
    return 2;
  }

  const command = parsed.command;
  if (command === undefined || command === 'help') {
    process.stdout.write(USAGE);
    return command === undefined ? 2 : 0;
  }

  if (command !== 'scan') {
    process.stderr.write(`unknown command: ${command}\n`);
    return 2;
  }

  const target = parsed.positionals[0];
  if (target === undefined) {
    process.stderr.write('missing <path> operand: usage: cnsa2-pki-audit scan <path> --deadline <date> [...]\n');
    return 2;
  }

  // E21: validate path before walk
  let st;
  try {
    st = fs.statSync(target);
  } catch (_) {
    process.stderr.write(`path not found: ${target}\n`);
    return 2;
  }

  const flags = parsed.flags;
  const options = { paths: [target] };
  
  // deadline
  if (flags['deadline'] === undefined) {
    const err = new Error('deadline is required (--deadline <date>)');
    err.code = 'E_TYPE';
    process.stderr.write(`${err.message}\n`);
    return 1;
  }
  options.deadline = flags['deadline'];
  
  if (flags['profile'] !== undefined) options.profile = flags['profile'];
  if (flags['scan-date'] !== undefined) options.scanDate = flags['scan-date'];
  if (flags['max-files'] !== undefined) {
    const n = Number(flags['max-files']);
    if (!Number.isFinite(n)) {
      process.stderr.write('Invalid --max-files value\n');
      return 2;
    }
    options.maxFiles = n;
  }

  const format = flags['format'] === undefined ? 'text' : flags['format'];
  const supported = ['text', 'json', 'sarif', 'cbom'];
  if (!supported.includes(format)) {
    process.stderr.write(`unsupported --format: ${format} (supported: ${supported.join(', ')})\n`);
    return 2;
  }

  try {
    const result = await auditEstate(options);
    
    if (format === 'json') {
      process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    } else if (format === 'sarif' || format === 'cbom') {
      // S13 adapter contract: one emitter for the CLI and the library.
      stdout.write(getAdapter(format).emit(result));
    } else {
      // Text format - minimal summary
      const { summary, verdicts } = result;
      process.stdout.write(`total: ${summary.total}\n`);
      process.stdout.write(`conformant: ${summary.conformant}\n`);
      process.stdout.write(`due: ${summary.due}\n`);
      process.stdout.write(`deprecated: ${summary.deprecated}\n`);
      process.stdout.write(`disallowed: ${summary.disallowed}\n`);
      process.stdout.write(`unknown: ${summary.unknown}\n`);
      process.stdout.write(`outOfScope: ${summary.outOfScope}\n`);
      process.stdout.write(`skipped: ${summary.skipped}\n`);
      process.stdout.write(`duplicates: ${summary.duplicates}\n`);
      process.stdout.write(`errors: ${summary.errors}\n`);
      if (verdicts.length > 0) {
        process.stdout.write('\nVerdicts:\n');
        for (const v of verdicts) {
          process.stdout.write(`  ${v.status}: ${v.reason}\n`);
        }
      }
    }
    
    // §1.4: exit 1 if any verdict status equals failOn (default 'due')
    const failOn = 'due';
    const hasFailOnVerdict = verdicts.some(v => v.status === failOn);
    return hasFailOnVerdict ? 1 : 0;
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    return exitCodeForError(err);
  }
}

module.exports = { runCli };