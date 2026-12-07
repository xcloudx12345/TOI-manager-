#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const APP_ID = 'com.guigugame.guigubahuangoverseas';
export const BUILD = 29;
const DAY = 86400;
const MAX_INPUT_BYTES = 8 * 1024 * 1024;
const DEFAULT_STATE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../work/v29-security/license-owner');
const DEFAULT_OUTPUT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../work/v29-security/license-policy');

function fail(message) {
  throw new Error(message);
}

export function epochSeconds() {
  return Math.floor(Date.now() / 1000);
}

function positiveInteger(value, name, minimum = 1) {
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < minimum) fail(`${name} must be an integer of at least ${minimum}.`);
  return number;
}

export function normalizeCertificate(value) {
  const result = String(value ?? '').replaceAll(':', '').trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(result)) fail('The APK signing certificate must be a SHA-256 fingerprint.');
  return result;
}

function deviceId(value) {
  const result = String(value ?? '').trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(result)) fail('The device ID must contain 64 hexadecimal characters.');
  return result;
}

export function decodeBase64(value, name) {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0
      || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) fail(`${name} is not valid Base64.`);
  const result = Buffer.from(value, 'base64');
  if (result.toString('base64') !== value) fail(`${name} is not canonical Base64.`);
  return result;
}

function readBounded(file, maximum = MAX_INPUT_BYTES) {
  if (file === '-') {
    const chunks = [];
    let length = 0;
    const chunk = Buffer.alloc(16384);
    while (true) {
      const count = fs.readSync(0, chunk, 0, chunk.length, null);
      if (count === 0) break;
      length += count;
      if (length > maximum) fail('Input exceeds the size limit.');
      chunks.push(Buffer.from(chunk.subarray(0, count)));
    }
    return Buffer.concat(chunks);
  }
  const descriptor = fs.openSync(file, 'r');
  try {
    if (fs.fstatSync(descriptor).size > maximum) fail('Input exceeds the size limit.');
    const value = fs.readFileSync(descriptor);
    if (value.length > maximum) fail('Input exceeds the size limit.');
    return value;
  } finally {
    fs.closeSync(descriptor);
  }
}

export function readJson(file) {
  try {
    return JSON.parse(readBounded(file).toString('utf8'));
  } catch (error) {
    fail(`Cannot read JSON from ${file}: ${error.message}`);
  }
}

function fsyncDirectory(directory) {
  let descriptor;
  try {
    descriptor = fs.openSync(directory, 'r');
    fs.fsyncSync(descriptor);
  } catch (error) {
    if (!['EINVAL', 'EPERM', 'EISDIR', 'ENOTSUP'].includes(error.code)) throw error;
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
  }
}

export function atomicWrite(file, content, mode = 0o600) {
  const directory = path.dirname(path.resolve(file));
  fs.mkdirSync(directory, { recursive: true, mode: mode === 0o600 ? 0o700 : 0o755 });
  const temporary = path.join(directory, `.${path.basename(file)}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`);
  let descriptor;
  try {
    descriptor = fs.openSync(temporary, 'wx', mode);
    fs.writeFileSync(descriptor, content);
    fs.fsyncSync(descriptor);
    fs.closeSync(descriptor);
    descriptor = undefined;
    fs.renameSync(temporary, file);
    fs.chmodSync(file, mode);
    fsyncDirectory(directory);
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
    fs.rmSync(temporary, { force: true });
  }
}

function writeJson(file, value, mode = 0o600) {
  atomicWrite(file, `${JSON.stringify(value, null, 2)}\n`, mode);
}

function withLock(lockFile, callback) {
  fs.mkdirSync(path.dirname(lockFile), { recursive: true, mode: 0o700 });
  let descriptor;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      descriptor = fs.openSync(lockFile, 'wx', 0o600);
      fs.writeFileSync(descriptor, JSON.stringify({ pid: process.pid, hostname: os.hostname(), createdAt: epochSeconds() }));
      fs.fsyncSync(descriptor);
      break;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      let lock;
      try { lock = readJson(lockFile); } catch { fail('The owner-state lock is unreadable. Check that no other command is running.'); }
      if (lock.hostname !== os.hostname() || !Number.isInteger(lock.pid) || lock.pid <= 0) fail('Owner state is locked by another command.');
      try { process.kill(lock.pid, 0); fail('Owner state is locked by a running command.'); }
      catch (probe) {
        if (probe.code !== 'ESRCH') throw probe;
        fs.unlinkSync(lockFile);
      }
    }
  }
  if (descriptor === undefined) fail('Cannot acquire the owner-state lock.');
  try {
    return callback();
  } finally {
    fs.closeSync(descriptor);
    fs.unlinkSync(lockFile);
  }
}

function signingKey(value) {
  const key = crypto.createPrivateKey(value);
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1')
    fail('The policy signing key must use ECDSA P-256.');
  return key;
}

export function signEnvelope(payload, privateKey) {
  const bytes = Buffer.from(JSON.stringify(payload), 'utf8');
  const signature = crypto.sign('sha256', bytes, { key: signingKey(privateKey), dsaEncoding: 'der' });
  return { payload: bytes.toString('base64'), signature: signature.toString('base64') };
}

export function verifyEnvelope(envelope, publicKey) {
  if (!envelope || typeof envelope !== 'object') fail('Signed envelope is missing.');
  const bytes = decodeBase64(envelope.payload, 'Signed payload');
  const signature = decodeBase64(envelope.signature, 'Signature');
  const key = publicKey instanceof crypto.KeyObject && publicKey.type === 'public'
    ? publicKey : crypto.createPublicKey(publicKey);
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1')
    fail('The policy public key must use ECDSA P-256.');
  if (!crypto.verify('sha256', bytes, { key, dsaEncoding: 'der' }, signature)) fail('Signature verification failed.');
  return JSON.parse(bytes.toString('utf8'));
}

function validateSettings(settings) {
  if (settings.schema !== 1 || settings.appId !== APP_ID || settings.build !== BUILD || settings.mode !== 'blacklist') fail('Invalid blacklist app settings.');
  normalizeCertificate(settings.apkSignerSha256);
  positiveInteger(settings.policyLifetimeSeconds, 'policyLifetimeSeconds', 60);
  const checkInterval = positiveInteger(settings.checkIntervalSeconds, 'checkIntervalSeconds');
  const maxOffline = positiveInteger(settings.maxOfflineSeconds, 'maxOfflineSeconds', 0);
  if (checkInterval > 300) fail('checkIntervalSeconds must not exceed 300.');
  if (maxOffline > DAY) fail('maxOfflineSeconds must not exceed 86400.');
}

function validateSource(source) {
  validateSettings(source);
  positiveInteger(source.sequence, 'sequence');
  if (!source.blockedDevices || typeof source.blockedDevices !== 'object' || Array.isArray(source.blockedDevices))
    fail('blockedDevices must be an object.');
  for (const [id, record] of Object.entries(source.blockedDevices)) {
    if (deviceId(id) !== id || !record || record.blocked !== true) fail('Invalid blocked-device record.');
    positiveInteger(record.updatedAt, 'blocked device updatedAt', 0);
    if (record.reason !== undefined && (typeof record.reason !== 'string' || record.reason.length > 500))
      fail('A block reason must contain at most 500 characters.');
  }
  return source;
}

function sourceFromState(config, state) {
  const blockedDevices = {};
  for (const id of Object.keys(state.blockedDevices).sort()) blockedDevices[id] = state.blockedDevices[id];
  return { schema: 1, appId: APP_ID, build: BUILD, mode: 'blacklist', apkSignerSha256: config.apkSignerSha256,
    sequence: state.sequence, policyLifetimeSeconds: config.policyLifetimeSeconds,
    checkIntervalSeconds: config.checkIntervalSeconds, maxOfflineSeconds: config.maxOfflineSeconds, blockedDevices };
}

function buildPolicy(source, privateKey, sequence, now) {
  validateSource(source);
  return signEnvelope({ schema: 1, appId: APP_ID, build: BUILD, mode: 'blacklist',
    apkSignerSha256: normalizeCertificate(source.apkSignerSha256), sequence,
    issuedAt: now, expiresAt: now + source.policyLifetimeSeconds,
    checkIntervalSeconds: source.checkIntervalSeconds, maxOfflineSeconds: source.maxOfflineSeconds,
    blockedDevices: source.blockedDevices }, privateKey);
}

function previousSequence(file, publicKey) {
  if (!fs.existsSync(file)) return 0;
  const payload = verifyEnvelope(readJson(file), publicKey);
  if (payload.schema !== 1 || payload.appId !== APP_ID || payload.build !== BUILD) fail('Existing policy has the wrong app identity.');
  return positiveInteger(payload.sequence, 'existing policy sequence');
}

function appendAudit(stateDirectory, event) {
  const file = path.join(stateDirectory, 'audit.jsonl');
  const descriptor = fs.openSync(file, 'a', 0o600);
  try { fs.writeFileSync(descriptor, `${JSON.stringify({ at: epochSeconds(), ...event })}\n`); fs.fsyncSync(descriptor); }
  finally { fs.closeSync(descriptor); }
  fs.chmodSync(file, 0o600);
}

function loadOwner(directory, migrateMode) {
  const config = readJson(path.join(directory, 'config.json'));
  const state = readJson(path.join(directory, 'license-state.json'));
  if (config.mode !== 'blacklist' || state.mode !== 'blacklist') {
    if (migrateMode !== 'blacklist') fail('Existing allowlist state requires explicit renew --mode blacklist migration.');
    if (Object.keys(state.devices ?? {}).length !== 0) fail('Refusing to migrate a nonempty allowlist automatically.');
    config.mode = 'blacklist';
    state.mode = 'blacklist';
    state.blockedDevices = {};
    delete state.devices;
  }
  validateSettings(config);
  validateSource(sourceFromState(config, state));
  const privateKey = readBounded(path.join(directory, 'policy-signing-key.pem'), 16384);
  const publicKey = crypto.createPublicKey(signingKey(privateKey));
  return { config, state, privateKey, publicKey };
}

function publishOwner(directory, owner, outputOverride) {
  const output = path.resolve(outputOverride ?? owner.config.outputDirectory);
  fs.mkdirSync(output, { recursive: true, mode: 0o755 });
  const policyFile = path.join(output, 'licenses.signed.json');
  const now = epochSeconds();
  owner.state.sequence = Math.max(owner.state.sequence + 1, previousSequence(policyFile, owner.publicKey) + 1, now);
  const source = sourceFromState(owner.config, owner.state);
  const envelope = buildPolicy(source, owner.privateKey, owner.state.sequence, now);
  writeJson(path.join(directory, 'license-state.json'), owner.state);
  writeJson(path.join(output, 'blacklist.source.json'), source, 0o644);
  writeJson(policyFile, envelope, 0o644);
  atomicWrite(path.join(output, 'policy-public-key.pem'), owner.publicKey.export({ type: 'spki', format: 'pem' }), 0o644);
  atomicWrite(path.join(output, 'policy-public-key.der'), owner.publicKey.export({ type: 'spki', format: 'der' }), 0o644);
  return { policyFile, sourceFile: path.join(output, 'blacklist.source.json'), sequence: owner.state.sequence,
    blockedDevices: Object.keys(source.blockedDevices).length, issuedAt: now, expiresAt: now + source.policyLifetimeSeconds };
}

export function normalizePolicyUrl(value) {
  let url;
  try { url = new URL(value); } catch { fail('The policy URL is invalid.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.port)
    fail('Use a public HTTPS GitHub raw URL without credentials, query parameters, or a fragment.');
  if (url.hostname === 'github.com') {
    const segments = url.pathname.split('/').filter(Boolean);
    if (segments.length < 5 || !['raw', 'blob'].includes(segments[2])) fail('Use a GitHub raw or blob file URL.');
    segments.splice(2, 1);
    url = new URL(`https://raw.githubusercontent.com/${segments.join('/')}`);
  }
  if (url.hostname !== 'raw.githubusercontent.com' || url.pathname.split('/').filter(Boolean).length < 4)
    fail('The policy must be hosted at raw.githubusercontent.com.');
  return url.toString();
}

function summarizePayload(payload, file) {
  const now = epochSeconds();
  return { file, signatureVerified: true, schema: payload.schema, appId: payload.appId, mode: payload.mode,
    build: payload.build, sequence: payload.sequence, issuedAt: payload.issuedAt, expiresAt: payload.expiresAt,
    expired: payload.expiresAt <= now, policyUrl: payload.policyUrl,
    blockedDevices: Object.entries(payload.blockedDevices ?? {}).map(([id, record]) => ({ deviceId: id, ...record })) };
}

function parseArguments(args) {
  const options = {};
  const positional = [];
  const known = new Set(['state-dir', 'output-dir', 'cert', 'lifetime-seconds', 'check-interval-seconds',
    'max-offline-seconds', 'url', 'out', 'source', 'public-key', 'mode', 'reason']);
  for (let index = 0; index < args.length; index++) {
    const value = args[index];
    if (!value.startsWith('--')) { positional.push(value); continue; }
    const name = value.slice(2);
    if (name === 'help') { options.help = true; continue; }
    if (!known.has(name)) fail(`Unknown option ${value}.`);
    if (options[name] !== undefined) fail(`Option ${value} was provided more than once.`);
    if (index + 1 >= args.length || args[index + 1].startsWith('--')) fail(`Missing value for ${value}.`);
    options[name] = args[++index];
  }
  return { command: positional.shift(), positional, options };
}

function requireCount(positional, minimum, maximum = minimum) {
  if (positional.length < minimum || positional.length > maximum) fail('Unexpected number of command arguments. Use --help.');
}

function help() {
  return `TOI v29 blacklist admin (Node 20)\n\n`
    + `init --cert SHA256 [--state-dir DIR] [--output-dir DIR]\n`
    + `blacklist DEVICE_ID [--reason TEXT] [--state-dir DIR]\n`
    + `unblock DEVICE_ID [--state-dir DIR]\n`
    + `renew [--mode blacklist] [--lifetime-seconds 172800] [--state-dir DIR]\n`
    + `inspect [SIGNED_FILE] [--public-key PEM] [--state-dir DIR]\n`
    + `bootstrap --url HTTPS_GITHUB_RAW_URL --out SIGNED_BOOTSTRAP [--state-dir DIR]\n`
    + `ci-renew --source blacklist.source.json --out licenses.signed.json\n`
    + `ci-manage --source blacklist.source.json --out licenses.signed.json\n\n`
    + `CI commands read LICENSE_SIGNING_KEY_PEM.\n`
    + `ci-manage also reads LICENSE_MANAGE_ACTION, LICENSE_DEVICE_ID, LICENSE_BLOCK_REASON.\n`;
}

function applyBlockAction(source, action, idValue, reasonValue) {
  const id = deviceId(idValue);
  if (action === 'blacklist') {
    const reason = String(reasonValue ?? '').trim();
    if (reason.length > 500) fail('The block reason must contain at most 500 characters.');
    source.blockedDevices[id] = { blocked: true, updatedAt: epochSeconds() };
    if (reason) source.blockedDevices[id].reason = reason;
  } else if (action === 'unblock') {
    delete source.blockedDevices[id];
  } else {
    fail('The action must be blacklist or unblock.');
  }
  return id;
}

export function main(args = process.argv.slice(2)) {
  const { command, positional, options } = parseArguments(args);
  if (!command || options.help) { process.stdout.write(help()); return; }
  const directory = path.resolve(options['state-dir'] ?? process.env.TOI_LICENSE_STATE ?? DEFAULT_STATE);
  if (command === 'init') {
    requireCount(positional, 0);
    const certificate = normalizeCertificate(options.cert);
    const outputDirectory = path.resolve(options['output-dir'] ?? DEFAULT_OUTPUT);
    fs.mkdirSync(path.dirname(directory), { recursive: true, mode: 0o700 });
    const result = withLock(`${directory}.init.lock`, () => {
      if (fs.existsSync(directory)) {
        const existing = loadOwner(directory);
        if (existing.config.apkSignerSha256 !== certificate) fail('Existing owner state belongs to a different APK signer.');
        return { initialized: true, existing: true, stateDirectory: directory,
          outputDirectory: existing.config.outputDirectory, publicKeyBase64: existing.publicKey.export({ type: 'spki', format: 'der' }).toString('base64') };
      }
      const stage = fs.mkdtempSync(`${directory}.initializing-`);
      fs.chmodSync(stage, 0o700);
      try {
        const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
        const config = { schema: 1, appId: APP_ID, build: BUILD, mode: 'blacklist', apkSignerSha256: certificate,
          policyLifetimeSeconds: positiveInteger(options['lifetime-seconds'] ?? 2 * DAY, 'lifetime-seconds', 60),
          checkIntervalSeconds: positiveInteger(options['check-interval-seconds'] ?? 300, 'check-interval-seconds'),
          maxOfflineSeconds: positiveInteger(options['max-offline-seconds'] ?? DAY, 'max-offline-seconds', 0), outputDirectory };
        validateSettings(config);
        const state = { schema: 1, mode: 'blacklist', sequence: 1, blockedDevices: {} };
        fs.writeFileSync(path.join(stage, 'policy-signing-key.pem'), pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
        writeJson(path.join(stage, 'config.json'), config);
        writeJson(path.join(stage, 'license-state.json'), state);
        fs.renameSync(stage, directory);
        fsyncDirectory(path.dirname(directory));
      } finally {
        fs.rmSync(stage, { recursive: true, force: true });
      }
      return withLock(path.join(directory, '.lock'), () => {
        const owner = loadOwner(directory);
        const published = publishOwner(directory, owner, outputDirectory);
        appendAudit(directory, { action: 'init', sequence: published.sequence });
        return { initialized: true, stateDirectory: directory, outputDirectory,
          signingKeyFile: path.join(directory, 'policy-signing-key.pem'),
          publicKeyBase64: owner.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), ...published };
      });
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }
  if (command === 'ci-renew' || command === 'ci-manage') {
    requireCount(positional, 0);
    if (!options.source || !options.out) fail('CI commands require --source and --out.');
    const sourceFile = path.resolve(options.source);
    const output = path.resolve(options.out);
    if (sourceFile === output) fail('The source registry and signed policy must use different files.');
    const result = withLock(path.join(path.dirname(sourceFile), '.license-policy.lock'), () => {
      const source = validateSource(readJson(sourceFile));
      const privateKey = process.env.LICENSE_SIGNING_KEY_PEM;
      if (!privateKey) fail('LICENSE_SIGNING_KEY_PEM is missing.');
      const publicKey = crypto.createPublicKey(signingKey(privateKey));
      let action;
      let id;
      if (command === 'ci-manage') {
        action = process.env.LICENSE_MANAGE_ACTION;
        id = applyBlockAction(source, action, process.env.LICENSE_DEVICE_ID, process.env.LICENSE_BLOCK_REASON);
      }
      const now = epochSeconds();
      const sequence = Math.max(source.sequence + (command === 'ci-manage' ? 1 : 0), previousSequence(output, publicKey) + 1, now);
      source.sequence = sequence;
      // Validate the source and create the ECDSA signature before either
      // public file changes. GitHub commits the source and policy together.
      const envelope = buildPolicy(source, privateKey, sequence, now);
      if (command === 'ci-manage') writeJson(sourceFile, source, 0o644);
      writeJson(output, envelope, 0o644);
      return { action, deviceId: id, sourceFile, policyFile: output, sequence,
        blockedDevices: Object.keys(source.blockedDevices).length, issuedAt: now, expiresAt: now + source.policyLifetimeSeconds };
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }
  if (command === 'inspect' && options['public-key']) {
    requireCount(positional, 1);
    const payload = verifyEnvelope(readJson(positional[0]), readBounded(options['public-key'], 16384));
    console.log(JSON.stringify(summarizePayload(payload, positional[0]), null, 2));
    return;
  }
  if (!fs.existsSync(directory)) fail('Owner state is missing. Run init with the APK signer fingerprint first.');
  const result = withLock(path.join(directory, '.lock'), () => {
    const owner = loadOwner(directory, command === 'renew' ? options.mode : undefined);
    if (command === 'inspect') {
      requireCount(positional, 0, 1);
      const file = positional[0] ?? path.join(owner.config.outputDirectory, 'licenses.signed.json');
      return summarizePayload(verifyEnvelope(readJson(file), owner.publicKey), file);
    }
    if (command === 'bootstrap') {
      requireCount(positional, 0);
      if (!options.url || !options.out) fail('bootstrap requires --url and --out.');
      const policyUrl = normalizePolicyUrl(options.url);
      const now = epochSeconds();
      const lifetime = positiveInteger(options['lifetime-seconds'] ?? 30 * DAY, 'lifetime-seconds', 60);
      const payload = { schema: 1, appId: APP_ID, policyUrl, issuedAt: now, expiresAt: now + lifetime };
      writeJson(path.resolve(options.out), signEnvelope(payload, owner.privateKey), 0o644);
      appendAudit(directory, { action: 'bootstrap', policyUrl, expiresAt: payload.expiresAt });
      return { file: path.resolve(options.out), policyUrl, issuedAt: now, expiresAt: payload.expiresAt };
    }
    let action;
    let id;
    if (command === 'blacklist' || command === 'unblock') {
      requireCount(positional, 1);
      id = applyBlockAction(owner.state, command, positional[0], options.reason);
      action = command;
    } else if (command === 'renew') {
      requireCount(positional, 0);
      for (const [argument, field, minimum] of [['lifetime-seconds', 'policyLifetimeSeconds', 60],
        ['check-interval-seconds', 'checkIntervalSeconds', 1], ['max-offline-seconds', 'maxOfflineSeconds', 0]]) {
        if (options[argument] !== undefined) owner.config[field] = positiveInteger(options[argument], argument, minimum);
      }
      validateSettings(owner.config);
      writeJson(path.join(directory, 'config.json'), owner.config);
      action = 'renew';
    } else {
      fail(`Unknown command ${command}. Use --help.`);
    }
    const published = publishOwner(directory, owner, options['output-dir']);
    appendAudit(directory, { action, deviceId: id, sequence: published.sequence });
    return { action, deviceId: id, ...published };
  });
  console.log(JSON.stringify(result, null, 2));
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`License admin error: ${error.message}\n`);
    process.exitCode = 1;
  }
}
