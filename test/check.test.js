import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import app from '../src/app.js';
import { mockDatabase } from '../test-support/db.js';

process.env.ADMIN_TOKEN = 'a'.repeat(48);
process.env.PRINCIPAL_TOKENS = '{}';
test('POST /check and authorise validate scope and return booleans', async t => {
    let granted = false;
    const execute = mockDatabase(t, async sql => {
        if (sql.includes('subject_attrs')) return [[{}]];
        if (granted && sql.includes('grant_chain')) return [[{ id: 1 }]];
        return [[]];
    });
    const server = app.listen(0, '127.0.0.1');
    t.after(() => server.close());
    await once(server, 'listening');
    const post = (body, path = 'check') => fetch(`http://127.0.0.1:${server.address().port}/${path}`, {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + process.env.ADMIN_TOKEN, 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });
    const scope = { principal_id: 2, action_id: 3, resource_id: '9007199254740993', resource_type: 'FILE' };
    assert.equal((await post({ ...scope, principal_id: 0 })).status, 400);
    assert.equal(execute.mock.callCount(), 0);
    assert.deepEqual(await (await post(scope)).json(), { allowed: false });
    assert.deepEqual(execute.mock.calls.at(-1).arguments[1], [3, scope.resource_id, 'FILE', 2]);
    granted = true;
    assert.deepEqual(await (await post(scope)).json(), { allowed: true });
    assert.deepEqual(await (await post(scope, 'authorise')).json(), { authorised: true });
});
