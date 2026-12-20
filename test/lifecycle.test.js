import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import pool from '../src/config/db.js';
import app from '../src/app.js';
import { migrate } from '../scripts/migrate.js';

test('HTTP and MySQL grant lifecycle', { skip: process.env.TEST_MYSQL !== '1' }, async t => {
    const prefix = 'test_' + randomBytes(10).toString('hex') + '_';
    const isolate = sql => sql.replace(/\b(actions|principals|permission_grants|audit_logs|roles|principal_roles|role_permissions|principal_attributes|resource_attributes|policies|policy_versions)\b/g, prefix + '$1');
    const execute = pool.execute.bind(pool);
    t.mock.method(pool, 'execute', (sql, values) => execute(isolate(sql), values));
    const acquire = pool.getConnection.bind(pool);
    t.mock.method(pool, 'getConnection', async () => {
        const db = await acquire();
        const run = db.execute.bind(db);
        db.execute = (sql, values) => run(isolate(sql), values);
        return db;
    });
    const created = [];
    t.after(async () => {
        try {
            for (const name of created.reverse()) await pool.query('DROP TABLE ' + name);
        } finally {
            await pool.end();
        }
    });
    await migrate({ query: async sql => {
        const ddl = isolate(sql).replace('IF NOT EXISTS ', '');
        const name = ddl.match(/^CREATE TABLE (\w+)/)[1];
        assert.ok(name.startsWith(prefix));
        await pool.query(ddl);
        created.push(name);
    } });
    const admin = 'a'.repeat(48);
    const user = 'b'.repeat(48);
    process.env.ADMIN_TOKEN = admin;
    process.env.PRINCIPAL_TOKENS = JSON.stringify({ 2: user });
    const server = app.listen(0, '127.0.0.1');
    t.after(() => server.close());
    await once(server, 'listening');
    async function post(path, body, status, token = admin) {
        const response = await fetch(`http://127.0.0.1:${server.address().port}/${path}`, {
            method: 'POST', body: JSON.stringify(body),
            headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' }
        });
        const text = await response.text();
        assert.equal(response.status, status, path + ' ' + text);
        return text && JSON.parse(text);
    }
    await post('actions', {}, 401, '');
    await post('actions', { name: 'read' }, 403, user);
    const { id: action_id } = await post('actions', { name: 'read' }, 201);
    for (const external_id of ['owner', 'editor', 'reader']) {
        await post('principals', { external_id, principal_type: 'USER' }, 201);
    }
    const scope = { action_id, resource_type: 'FILE', resource_id: '9007199254740993' };
    const expiry = hours => new Date(Date.now() + hours * 3600000).toISOString();
    const root = { ...scope, grantor_id: 1, grantee_id: 2, expires_at: expiry(2), can_delegate: true };
    await post('grants', root, 403, user);
    const { id } = await post('grants', root, 201);
    const child = { ...scope, grantor_id: 2, grantee_id: 3, expires_at: expiry(1), parent_grant_id: id };
    for (const patch of [{ parent_grant_id: null }, { resource_id: 1 }, { expires_at: expiry(3) }, { grantor_id: 1 }]) {
        await post('grants', { ...child, ...patch }, 403, user);
    }
    const delegated = await post('grants', { ...child, can_delegate: true }, 201, user);
    const cycle = await post('grants', { ...child, grantor_id: 3, grantee_id: 1,
        parent_grant_id: delegated.id }, 403);
    assert.equal(cycle.error, 'Circular delegation');
    await post('grants', { ...root, grantee_id: 1 }, 403);
    const check = () => post('check', { ...scope, principal_id: 3 }, 200);
    assert.deepEqual(await check(), { allowed: true });
    await post('grants/' + id + '/revoke', {}, 404, user);
    await post('grants/' + id + '/revoke', {}, 204);
    assert.deepEqual(await check(), { allowed: false });
    await post('grants', child, 403, user);
    const other = await post('grants', { ...root, can_delegate: false }, 201);
    await post('grants', { ...child, parent_grant_id: other.id }, 403, user);
    await post('principals/2/disable', {}, 204);
    await post('grants', root, 403);

    await post('check', {}, 400);
    await post('actions', { name: 'read' }, 409);
    const [events] = await execute(isolate('SELECT * FROM audit_logs ORDER BY id'));
    assert.equal(events[0].actor, 'anonymous');
    assert.equal(events[0].reason, 'invalid_credentials');
    assert.ok(events.some(e => e.actor === '2' && e.operation === 'grant.create'
        && e.target.parent_grant_id === id && e.outcome === 'ALLOWED'));
    assert.ok(events.some(e => e.operation === 'grant.revoke' && e.target.id === String(id)));
    const checks = events.filter(e => e.operation === 'permission.check' && e.http_status === 200);
    assert.deepEqual(checks.map(e => e.outcome), ['ALLOWED', 'DENIED']);
    assert.equal(checks[1].target.resource_id, scope.resource_id);
    assert.equal(events.at(-2).reason, 'validation_failed');
    assert.equal(events.at(-1).reason, 'duplicate');
    assert.ok(!JSON.stringify(events).includes(admin) && !JSON.stringify(events).includes(user));

    const subject = { principal_id: 3 };
    const unknown = await post('check', { ...scope, principal_id: 999 }, 200);
    assert.equal(unknown.allowed, false);
    await post('check', { ...scope, ...subject }, 403, user);
    await post('check', { ...scope, ...subject, attributes: { level: 5 } }, 400);
    await post('roles', { name: 'reader' }, 403, user);
    const reader = await post('roles', { name: 'reader' }, 201);
    const senior = await post('roles', { name: 'senior', parent_role_id: reader.id }, 201);
    const member = 'roles/' + senior.id + '/members/';
    const permission = 'roles/' + reader.id + '/permissions/';
    await post(permission + 'add', scope, 204);
    await post(member + 'add', subject, 204);
    assert.equal((await check()).allowed, true);
    assert.equal((await post('check', { ...subject, ...scope, resource_id: 1 }, 200)).allowed, false);
    await post(member + 'remove', subject, 204);
    assert.equal((await check()).allowed, false);
    await post(member + 'add', subject, 204);
    await post(permission + 'remove', scope, 204);
    assert.equal((await check()).allowed, false);

    const attributes = { department: 'ops', clearance: 3 };
    await post('principals/3/attributes', { attributes }, 403, user);
    await post('principals/3/attributes', { attributes }, 204);
    const conditions = [
        { field: 'principal.department', op: 'eq', value: { field: 'resource.department' } },
        { field: 'principal.clearance', op: 'gte', value: 3 }
    ];
    const policy = await post('policies', { name: 'team', action_id, resource_type: 'FILE',
        effect: 'ALLOW', conditions }, 201);
    const base = 'policies/' + policy.id;
    assert.equal((await check()).allowed, false);
    await post('resources/attributes', { resource_type: 'FILE', resource_id: scope.resource_id,
        attributes: { department: 'ops' } }, 204);
    assert.equal((await check()).allowed, true);
    const draft = await post(base + '/versions', { effect: 'DENY', conditions }, 201);
    assert.equal(draft.version, 2);
    assert.equal((await check()).allowed, true);
    await post(base + '/activate', { version: 99 }, 404);
    await post(base + '/activate', { version: 2 }, 204);
    await post(permission + 'add', scope, 204);
    await post('grants', { ...root, grantee_id: 3 }, 201);
    assert.equal((await check()).allowed, false);
    const [logged] = await execute(isolate('SELECT target FROM audit_logs ORDER BY id DESC LIMIT 1'));
    assert.deepEqual(logged[0].target.policy_versions, [
        { policy_id: String(policy.id), version: 2, effect: 'DENY', matched: true }
    ]);
    await post(base + '/activate', { version: 1 }, 204);
    const history = await post(base + '/history', {}, 200);
    assert.deepEqual(history.versions.map(v => v.version), [2, 1]);
    assert.equal(history.versions[0].active_version, 1);
    assert.equal((await check()).allowed, true);
    // A delegated issuer must pass policy checks even with a valid delegable grant.
    const parent = await post('grants', { ...root, grantee_id: 3 }, 201);
    const recipient = await post('principals', { external_id: 'guest', principal_type: 'USER' }, 201);
    const onward = { ...child, grantor_id: 3, grantee_id: recipient.id, parent_grant_id: parent.id };
    await post(base + '/activate', { version: 2 }, 204);
    await post('grants', onward, 403);
    await post(base + '/activate', { version: 1 }, 204);
    await post('grants', onward, 201);
    await post('principals/3/disable', {}, 204);
    assert.equal((await check()).allowed, false);
    await post(base + '/activate', { version: null }, 204);

    // Opposing edges must not both succeed even when submitted concurrently.
    const opposing = [ [1, recipient.id], [recipient.id, 1] ];
    const responses = await Promise.all(opposing.map(([grantor_id, grantee_id]) =>
        fetch(`http://127.0.0.1:${server.address().port}/grants`, {
            method: 'POST',
            headers: { Authorization: 'Bearer ' + admin, 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...root, resource_id: 555, grantor_id, grantee_id })
        })));
    assert.deepEqual(responses.map(r => r.status).sort(), [201, 403]);
    await Promise.all(responses.map(r => r.text()));

    // Force audit failure after insertion and verify rollback.
    const auditTable = prefix + 'audit_logs';
    assert.ok(created.includes(auditTable));
    await pool.query('DROP TABLE ' + auditTable);
    created.splice(created.indexOf(auditTable), 1);
    await post('actions', { name: 'must-rollback' }, 503);
    const [actions] = await execute(isolate('SELECT name FROM actions'));
    assert.deepEqual(actions.map(row => row.name), ['read']);
});
