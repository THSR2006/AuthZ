import pool from '../src/config/db.js';

export function mockDatabase(t, implementation) {
    const execute = t.mock.fn(implementation);
    const audit = t.mock.fn(async () => [{}]);
    const dispatch = (sql, params) => sql.startsWith('INSERT INTO audit_logs')
        ? audit(sql, params) : execute(sql, params);
    t.mock.method(pool, 'execute', dispatch);
    t.mock.method(pool, 'getConnection', async () => ({
        execute: dispatch,
        beginTransaction() {}, commit() {}, rollback() {}, release() {}
    }));
    return execute;
}
