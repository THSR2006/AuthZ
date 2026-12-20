import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import app from '../src/app.js';
import { mockDatabase } from '../test-support/db.js';

process.env.ADMIN_TOKEN = 'a'.repeat(48);
process.env.PRINCIPAL_TOKENS = '{}';
test('POST /principals validates input and binds insert values', async t => {
    const execute = mockDatabase(t, async () => [{ insertId: 7 }]);
    const server = app.listen(0, '127.0.0.1');
    t.after(() => server.close());
    await once(server, 'listening');
    const post = body => fetch(`http://127.0.0.1:${server.address().port}/principals`, {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + process.env.ADMIN_TOKEN, 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });

    const valid = { external_id: ' user-1 ', principal_type: 'USER' };
    for (const body of [
        {}, { external_id: 'abc' }, { principal_type: 'USER' },
        { ...valid, external_id: ' ' }, { ...valid, external_id: 'a'.repeat(129) },
        { ...valid, principal_type: 'ADMIN' }, { ...valid, id: 1 }
    ]) {
        assert.equal((await post(body)).status, 400);
    }
    assert.equal(execute.mock.callCount(), 0);

    for (const principal_type of ['USER', 'SERVICE', 'AI_AGENT']) {
        const response = await post({ ...valid, principal_type });
        assert.equal(response.status, 201);
        assert.deepEqual(await response.json(), { id: 7 });
        assert.deepEqual(execute.mock.calls.at(-1).arguments[1], ['user-1', principal_type]);
    }

    execute.mock.mockImplementation(async () => {
        throw Object.assign(new Error(), { code: 'ER_DUP_ENTRY' });
    });
    assert.equal((await post(valid)).status, 409);
});
