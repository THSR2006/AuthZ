import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import app from '../src/app.js';
import { mockDatabase } from '../test-support/db.js';

process.env.ADMIN_TOKEN = 'a'.repeat(48);
process.env.PRINCIPAL_TOKENS = '{}';
test('POST /grants validates input and binds insert values', async t => {
    const execute = mockDatabase(t, async sql => {
        if (sql.includes('subject_attrs')) return [[{}]];
        if (sql.startsWith('INSERT')) return [{ insertId: 7, affectedRows: 1 }];
        return [[]];
    });
    const server = app.listen(0, '127.0.0.1');
    t.after(() => server.close());
    await once(server, 'listening');
    const post = body => fetch(`http://127.0.0.1:${server.address().port}/grants`, {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + process.env.ADMIN_TOKEN, 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });

    const expires = Math.floor(Date.now() / 1000) + 3600;
    const grant = {
        grantor_id: 1, grantee_id: 2, action_id: 3, resource_id: '9007199254740993',
        resource_type: ' document ', expires_at: new Date(expires * 1000).toISOString()
    };
    for (const patch of [
        { grantor_id: 0 }, { grantee_id: null }, { action_id: 1.5 },
        { resource_id: '9223372036854775808' }, { resource_type: ' ' },
        { expires_at: '2020-01-01T00:00:00Z' }, { expires_at: 'invalid' },
        { revoked_at: null }, { can_delegate: 'false' }, { parent_grant_id: -1 }
    ]) {
        assert.equal((await post({ ...grant, ...patch })).status, 400);
    }
    assert.equal(execute.mock.callCount(), 0);
    const response = await post(grant);
    assert.equal(response.status, 201);
    assert.deepEqual(await response.json(), { id: 7 });
    assert.deepEqual(execute.mock.calls.at(-1).arguments[1],
        [3, grant.resource_id, 'document', null, false, expires, 1, 2]);

    assert.equal((await post({ ...grant, parent_grant_id: 5, can_delegate: true })).status, 201);
    assert.deepEqual(execute.mock.calls.at(-1).arguments[1].slice(9, 11), [5, true]);
    for (const code of ['ER_NO_REFERENCED_ROW_2', 'ER_CHECK_CONSTRAINT_VIOLATED']) {
        execute.mock.mockImplementation(async sql => {
            if (!sql.startsWith('INSERT')) return [[]];
            throw Object.assign(new Error(), { code });
        });
        assert.equal((await post(grant)).status, 400);
    }
});
