import { RequestError } from './audit.js';
import { roleSchema, membershipSchema, permissionSchema, principalAttributes, resourceAttributes,
    policySchema, ruleSchema, activationSchema } from './validator.js';

const done = reason => ({ status: 204, reason });

async function lockPolicy(db, id) {
    const [[policy]] = await db.execute('SELECT id FROM policies WHERE id=CAST(? AS SIGNED) FOR UPDATE', [id]);
    if (!policy) throw new RequestError(404, 'unknown_policy', 'Unknown policy');
}

async function appendVersion(db, id, version, rule) {
    await db.execute(
        'INSERT INTO policy_versions (policy_id, version, effect, conditions) VALUES (?, ?, ?, ?)',
        [id, version, rule.effect, JSON.stringify(rule.conditions)]);
}

export function registerManagement(endpoint) {
    const admin = (path, operation, schema, handler) => endpoint(path, operation, schema, handler, true);

    admin('/roles', 'role.create', roleSchema, async (data, req, db) => {
        const [result] = await db.execute('INSERT INTO roles (name, parent_role_id) VALUES (?, ?)',
            [data.name, data.parent_role_id]);
        return { status: 201, reason: 'created', body: { id: result.insertId } };
    });

    for (const add of [true, false]) {
        const verb = add ? 'add' : 'remove';
        admin('/roles/:id/members/' + verb, 'role.member.' + verb, membershipSchema, async (data, req, db) => {
            await db.execute(add
                ? 'INSERT INTO principal_roles (role_id, principal_id) VALUES (?, ?)'
                : 'DELETE FROM principal_roles WHERE role_id=CAST(? AS SIGNED) AND principal_id=CAST(? AS SIGNED)',
            [req.params.id, data.principal_id]);
            return done(verb);
        });
        admin('/roles/:id/permissions/' + verb, 'role.permission.' + verb, permissionSchema, async (data, req, db) => {
            await db.execute(add
                ? 'INSERT INTO role_permissions (role_id, action_id, resource_type, resource_id) VALUES (?, ?, ?, ?)'
                : `DELETE FROM role_permissions WHERE role_id=CAST(? AS SIGNED)
                   AND action_id=CAST(? AS SIGNED) AND resource_type=? AND resource_id=CAST(? AS SIGNED)`,
            [req.params.id, data.action_id, data.resource_type, data.resource_id]);
            return done(verb);
        });
    }

    admin('/principals/:id/attributes', 'principal.attributes', principalAttributes, async (data, req, db) => {
        const attrs = JSON.stringify(data.attributes);
        await db.execute(`INSERT INTO principal_attributes (principal_id, attributes) VALUES (?, ?)
                          ON DUPLICATE KEY UPDATE attributes=?`, [req.params.id, attrs, attrs]);
        return done('replaced');
    });
    admin('/resources/attributes', 'resource.attributes', resourceAttributes, async (data, req, db) => {
        const attrs = JSON.stringify(data.attributes);
        await db.execute(`INSERT INTO resource_attributes (resource_type, resource_id, attributes) VALUES (?, ?, ?)
                          ON DUPLICATE KEY UPDATE attributes=?`, [data.resource_type, data.resource_id, attrs, attrs]);
        return done('replaced');
    });

    admin('/policies', 'policy.create', policySchema, async (data, req, db) => {
        const [result] = await db.execute(
            'INSERT INTO policies (name, action_id, resource_type, active_version) VALUES (?, ?, ?, 1)',
            [data.name, data.action_id, data.resource_type]);
        await appendVersion(db, result.insertId, 1, data);
        req.target.version = 1;
        return { status: 201, reason: 'activated', body: { id: result.insertId, version: 1 } };
    });
    admin('/policies/:id/versions', 'policy.version', ruleSchema, async (data, req, db) => {
        const { id } = req.params;
        await lockPolicy(db, id);
        const [[{ version }]] = await db.execute(
            'SELECT MAX(version)+1 AS version FROM policy_versions WHERE policy_id=CAST(? AS SIGNED)', [id]);
        await appendVersion(db, id, Number(version), data);
        req.target.version = Number(version);
        return { status: 201, reason: 'draft_created', body: { version: Number(version) } };
    });
    admin('/policies/:id/activate', 'policy.activate', activationSchema, async ({ version }, req, db) => {
        const { id } = req.params;
        await lockPolicy(db, id);
        if (version !== null) {
            const [[found]] = await db.execute(
                'SELECT version FROM policy_versions WHERE policy_id=CAST(? AS SIGNED) AND version=?', [id, version]);
            if (!found) throw new RequestError(404, 'unknown_version', 'Unknown version');
        }
        await db.execute('UPDATE policies SET active_version=? WHERE id=CAST(? AS SIGNED)', [version, id]);
        return done(version === null ? 'deactivated' : 'activated');
    });
    admin('/policies/:id/history', 'policy.history', null, async (_, req, db) => {
        const [versions] = await db.execute(
            `SELECT v.version, v.effect, v.conditions, v.created_at, p.active_version
             FROM policies p JOIN policy_versions v ON v.policy_id=p.id
             WHERE p.id=CAST(? AS SIGNED) ORDER BY v.version DESC`, [req.params.id]);
        if (!versions.length) throw new RequestError(404, 'unknown_policy', 'Unknown policy');
        return { status: 200, reason: 'history', body: { versions } };
    });
}
