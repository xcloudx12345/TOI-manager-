import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { APP_ID, BUILD, normalizePolicyUrl, verifyEnvelope } from './license-admin.mjs';

const script = fileURLToPath(new URL('./license-admin.mjs', import.meta.url));

test('blacklist defaults to allow, signs block/unblock, validates CI before writes, and migrates empty state', () => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'toi-blacklist-test-'));
  const state = path.join(temporary, 'owner');
  const output = path.join(temporary, 'public');
  const certificate = 'ab'.repeat(32);
  const run = (args, expected = 0, extraEnvironment = {}) => {
    const result = spawnSync(process.execPath, [script, ...args], {
      encoding: 'utf8', timeout: 15000, env: { ...process.env, ...extraEnvironment },
    });
    assert.equal(result.status, expected, result.error?.message ?? result.stderr);
    return result.stdout.trim() ? JSON.parse(result.stdout) : null;
  };
  const command = (...args) => run([...args, '--state-dir', state]);
  try {
    const init = command('init', '--cert', certificate, '--output-dir', output);
    assert.equal(init.initialized, true);
    assert.equal(fs.statSync(state).mode & 0o777, 0o700);
    for (const name of ['policy-signing-key.pem', 'license-state.json', 'config.json'])
      assert.equal(fs.statSync(path.join(state, name)).mode & 0o777, 0o600);
    assert.equal(fs.existsSync(path.join(state, 'runtime-key.bin')), false);
    const publicKey = fs.readFileSync(path.join(output, 'policy-public-key.pem'));
    const signingKey = fs.readFileSync(path.join(state, 'policy-signing-key.pem'));
    const policyFile = path.join(output, 'licenses.signed.json');
    const sourceFile = path.join(output, 'blacklist.source.json');
    const policy = () => verifyEnvelope(JSON.parse(fs.readFileSync(policyFile)), publicKey);
    const empty = policy();
    assert.deepEqual(empty.blockedDevices, {});
    assert.equal(empty.mode, 'blacklist');
    assert.equal(empty.devices, undefined);
    assert.equal(empty.appId, APP_ID);
    assert.equal(empty.build, BUILD);
    assert.equal(empty.apkSignerSha256, certificate);
    assert.equal(empty.checkIntervalSeconds, 300);
    assert.equal(empty.maxOfflineSeconds, 86400);
    assert.equal(empty.expiresAt - empty.issuedAt, 172800);
    assert.equal(command('init', '--cert', certificate).existing, true);
    assert.ok(fs.readFileSync(path.join(state, 'policy-signing-key.pem')).equals(signingKey));

    const id = '12'.repeat(32);
    const blocked = command('blacklist', id, '--reason', 'Owner test');
    assert.ok(blocked.sequence > empty.sequence);
    assert.equal(policy().blockedDevices[id].blocked, true);
    assert.equal(policy().blockedDevices[id].reason, 'Owner test');
    assert.equal(policy().blockedDevices['34'.repeat(32)], undefined);
    const envelope = JSON.parse(fs.readFileSync(policyFile));
    const forged = { ...policy(), blockedDevices: {} };
    assert.throws(() => verifyEnvelope({ ...envelope, payload: Buffer.from(JSON.stringify(forged)).toString('base64') }, publicKey), /Signature verification failed/);
    const signature = Buffer.from(envelope.signature, 'base64'); signature[signature.length - 1] ^= 1;
    assert.throws(() => verifyEnvelope({ ...envelope, signature: signature.toString('base64') }, publicKey), /Signature verification failed/);
    const unblocked = command('unblock', id);
    assert.ok(unblocked.sequence > blocked.sequence);
    assert.deepEqual(policy().blockedDevices, {});
    const renewed = command('renew');
    assert.ok(renewed.sequence > unblocked.sequence);

    const bootstrapFile = path.join(temporary, 'bootstrap.signed.json');
    const bootstrap = command('bootstrap', '--url', 'https://github.com/owner/licenses/blob/main/licenses.signed.json', '--out', bootstrapFile);
    assert.equal(bootstrap.policyUrl, 'https://raw.githubusercontent.com/owner/licenses/main/licenses.signed.json');
    assert.equal(verifyEnvelope(JSON.parse(fs.readFileSync(bootstrapFile)), publicKey).appId, APP_ID);
    assert.equal(run(['inspect', bootstrapFile, '--public-key', path.join(output, 'policy-public-key.pem')]).signatureVerified, true);

    fs.writeFileSync(path.join(state, '.lock'), JSON.stringify({ pid: process.pid, hostname: os.hostname() }));
    run(['renew', '--state-dir', state], 1);
    fs.unlinkSync(path.join(state, '.lock'));
    fs.writeFileSync(path.join(state, '.lock'), JSON.stringify({ pid: 2147483647, hostname: os.hostname() }));
    assert.ok(command('renew').sequence > renewed.sequence);

    const environment = { LICENSE_SIGNING_KEY_PEM: signingKey.toString('utf8') };
    const manage = (input, expected = 0) => run(['ci-manage', '--source', sourceFile, '--out', policyFile], expected, { ...environment, ...input });
    const ciBlocked = manage({ LICENSE_MANAGE_ACTION: 'blacklist', LICENSE_DEVICE_ID: id,
      LICENSE_BLOCK_REASON: 'Remote block $(not-shell) `literal`' });
    assert.equal(policy().blockedDevices[id].reason, 'Remote block $(not-shell) `literal`');
    assert.equal(JSON.parse(fs.readFileSync(sourceFile)).blockedDevices[id].blocked, true);
    assert.equal(policy().sequence, JSON.parse(fs.readFileSync(sourceFile)).sequence);
    const ciRenewed = run(['ci-renew', '--source', sourceFile, '--out', policyFile], 0, environment);
    assert.ok(ciRenewed.sequence > ciBlocked.sequence);
    const ciUnblocked = manage({ LICENSE_MANAGE_ACTION: 'unblock', LICENSE_DEVICE_ID: id });
    assert.ok(ciUnblocked.sequence > ciRenewed.sequence);
    assert.deepEqual(policy().blockedDevices, {});
    assert.deepEqual(JSON.parse(fs.readFileSync(sourceFile)).blockedDevices, {});
    const originalFiles = [fs.readFileSync(sourceFile), fs.readFileSync(policyFile)];
    manage({ LICENSE_MANAGE_ACTION: 'blacklist', LICENSE_DEVICE_ID: 'invalid' }, 1);
    manage({ LICENSE_MANAGE_ACTION: 'grant', LICENSE_DEVICE_ID: id }, 1);
    manage({ LICENSE_MANAGE_ACTION: 'blacklist', LICENSE_DEVICE_ID: id, LICENSE_BLOCK_REASON: 'a'.repeat(501) }, 1);
    assert.ok(fs.readFileSync(sourceFile).equals(originalFiles[0]));
    assert.ok(fs.readFileSync(policyFile).equals(originalFiles[1]));
    const invalidSource = JSON.parse(fs.readFileSync(sourceFile));
    invalidSource.maxOfflineSeconds = 86401;
    const invalidFile = path.join(temporary, 'invalid-source.json');
    fs.writeFileSync(invalidFile, JSON.stringify(invalidSource));
    run(['ci-renew', '--source', invalidFile, '--out', path.join(temporary, 'invalid-policy.json')], 1, environment);
    assert.equal(fs.existsSync(path.join(temporary, 'invalid-policy.json')), false);
    for (const file of fs.readdirSync(output))
      assert.equal(fs.readFileSync(path.join(output, file)).includes(signingKey), false);

    const config = JSON.parse(fs.readFileSync(path.join(state, 'config.json')));
    const ownerState = JSON.parse(fs.readFileSync(path.join(state, 'license-state.json')));
    delete config.mode;
    delete ownerState.mode;
    delete ownerState.blockedDevices;
    ownerState.devices = {};
    fs.writeFileSync(path.join(state, 'config.json'), JSON.stringify(config));
    fs.writeFileSync(path.join(state, 'license-state.json'), JSON.stringify(ownerState));
    const legacyAes = crypto.randomBytes(32);
    fs.writeFileSync(path.join(state, 'runtime-key.bin'), legacyAes);
    run(['renew', '--state-dir', state], 1);
    command('renew', '--mode', 'blacklist');
    assert.equal(policy().mode, 'blacklist');
    assert.ok(fs.readFileSync(path.join(state, 'runtime-key.bin')).equals(legacyAes));
    assert.ok(fs.readFileSync(path.join(state, 'policy-signing-key.pem')).equals(signingKey));
    ownerState.devices = { [id]: { enabled: true } };
    fs.writeFileSync(path.join(state, 'config.json'), JSON.stringify(config));
    fs.writeFileSync(path.join(state, 'license-state.json'), JSON.stringify(ownerState));
    run(['renew', '--mode', 'blacklist', '--state-dir', state], 1);
    assert.equal(JSON.parse(fs.readFileSync(path.join(state, 'license-state.json'))).devices[id].enabled, true);
  } finally {
    fs.rmSync(temporary, { recursive: true, force: true });
  }
});

test('bootstrap URLs reject credentials and non-GitHub hosts', () => {
  assert.equal(normalizePolicyUrl('https://raw.githubusercontent.com/a/b/main/licenses.signed.json'),
    'https://raw.githubusercontent.com/a/b/main/licenses.signed.json');
  for (const url of ['http://raw.githubusercontent.com/a/b/main/x.json', 'https://example.com/a/b/c/d',
    'https://token@raw.githubusercontent.com/a/b/main/x.json', 'https://raw.githubusercontent.com/a/b/main/x.json?token=secret'])
    assert.throws(() => normalizePolicyUrl(url));
});
