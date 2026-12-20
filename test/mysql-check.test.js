import test from 'node:test';
import assert from 'node:assert/strict';
import pool from '../src/config/db.js';
import { checkAuthorisation } from '../src/repository.js';

test('MySQL evaluates grant chains using read-only fixtures', {
    skip: process.env.TEST_MYSQL !== '1'
}, async t => {
    t.after(() => pool.end());
    const execute = pool.execute.bind(pool);
    assert.equal(typeof await checkAuthorisation(1, 1, 1, 'FILE'), 'boolean');
    // Shadow live tables with statement-local rows.
    let delegate = 1, revoked = 'NULL', expiry = 3, disabled = 'NULL', parent = 'NULL';
    t.mock.method(pool, 'execute', (sql, values) => execute(sql.replace('WITH RECURSIVE', `
        WITH RECURSIVE principals AS (
            SELECT 1 id, NULL disabled_at UNION ALL SELECT 2, ${disabled} UNION ALL SELECT 3, NULL
        ), permission_grants AS (
            SELECT 10 id, 1 grantor_id, 2 grantee_id, 4 action_id, 5 resource_id,
                   'FILE' resource_type, ${parent} parent_grant_id, ${delegate} can_delegate,
                   NOW() + INTERVAL ${expiry} HOUR expires_at, ${revoked} revoked_at
            UNION ALL SELECT 11, 2, 3, 4, 5, 'FILE', 10, 1, NOW() + INTERVAL 2 HOUR, NULL
        ),`), values));
    const check = (id = 3) => checkAuthorisation(id, 4, 5, 'FILE');
    assert.equal(await check(2), true);
    assert.equal(await check(), true);
    assert.equal(await checkAuthorisation(3, 4, 6, 'FILE'), false);
    assert.equal(await checkAuthorisation(3, 4, 5, 'file'), false);
    delegate = 0;
    assert.equal(await check(), false);
    delegate = 1;
    revoked = 'NOW()';
    assert.equal(await check(), false);
    revoked = 'NULL';
    expiry = -1;
    assert.equal(await check(2), false);
    expiry = 1;
    assert.equal(await check(), false);
    expiry = 3;
    disabled = 'NOW()';
    assert.equal(await check(), false);
    disabled = 'NULL';
    parent = 99;
    assert.equal(await check(), false);
});
