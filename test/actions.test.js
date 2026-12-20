import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import app from '../src/app.js';
import { mockDatabase } from '../test-support/db.js';

process.env.ADMIN_TOKEN = 'a'.repeat(48);
process.env.PRINCIPAL_TOKENS = '{}';
test('POST /actions validates input and binds insert values', async t => {
    const execute = mockDatabase(t, async () => [{ insertId: 7 }]);
    const server = app.listen(0, '127.0.0.1');
    t.after(() => server.close());
    await once(server, 'listening');
    const post = body => fetch(`http://127.0.0.1:${server.address().port}/actions`, {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + process.env.ADMIN_TOKEN, 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });

    for (const body of [{}, { name: ' ' }, { name: 'x'.repeat(65) },
        { name: 'read', description: 'x'.repeat(256) }]) {
        assert.equal((await post(body)).status, 400);
    }
    assert.equal(execute.mock.callCount(), 0);
    const response = await post({ name: ' read ' });
    assert.equal(response.status, 201);
    assert.deepEqual(await response.json(), { id: 7 });
    assert.deepEqual(execute.mock.calls[0].arguments[1], ['read', null]);

    execute.mock.mockImplementation(async () => {
        throw Object.assign(new Error(), { code: 'ER_DUP_ENTRY' });
    });
    assert.equal((await post({ name: 'read' })).status, 409);
});
