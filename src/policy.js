import { ruleSchema } from './validator.js';
import { checkAuthorisation } from './repository.js';

function read(context, field) {
    const [source, key] = field.split('.');
    const values = context[source];
    return Object.hasOwn(values, key) ? values[key] : undefined;
}

export function matches(conditions, context) {
    return conditions.every(({ field, op, value }) => {
        const left = read(context, field);
        const right = typeof value === 'object' ? read(context, value.field) : value;
        if (left === undefined || typeof left !== typeof right) return false;
        if (op === 'eq') return left === right;
        if (op === 'neq') return left !== right;
        if (typeof left !== 'number') return false;
        return op === 'gte' ? left >= right : op === 'lte' && left <= right;
    });
}

export async function evaluatePolicies(db, scope, target) {
    const { principal_id, resource_type, resource_id, action_id } = scope;
    const [[subject]] = await db.execute(
        `SELECT pa.attributes AS subject_attrs, ra.attributes AS resource_attrs
         FROM principals p
         LEFT JOIN principal_attributes pa ON pa.principal_id=p.id
         LEFT JOIN resource_attributes ra ON ra.resource_type=? AND ra.resource_id=CAST(? AS SIGNED)
         WHERE p.id=CAST(? AS SIGNED) AND p.disabled_at IS NULL`,
        [resource_type, resource_id, principal_id]);
    if (!subject) return 'inactive_or_unknown';
    const context = { principal: subject.subject_attrs ?? {}, resource: subject.resource_attrs ?? {} };
    const [rules] = await db.execute(
        `SELECT p.id, v.version, v.effect, v.conditions FROM policies p
         LEFT JOIN policy_versions v ON v.policy_id=p.id AND v.version=p.active_version
         WHERE p.action_id=CAST(? AS SIGNED) AND p.resource_type=? AND p.active_version IS NOT NULL
         ORDER BY p.id`, [action_id, resource_type]);
    target.policy_versions = rules.map(({ id, version, effect, conditions }) => {
        const rule = ruleSchema.parse({ effect, conditions });
        return { policy_id: String(id), version, effect, matched: matches(rule.conditions, context) };
    });
    if (target.policy_versions.some(r => r.matched && r.effect === 'DENY')) return 'policy_deny';
    return target.policy_versions.some(r => r.matched) ? 'policy_allow' : 'no_match';
}

export async function decide(db, scope, target) {
    const policy = await evaluatePolicies(db, scope, target);
    if (policy !== 'no_match') return { allowed: policy === 'policy_allow', reason: policy };
    const { principal_id, action_id, resource_id, resource_type } = scope;
    const [[role]] = await db.execute(
        `WITH RECURSIVE inherited AS (
            SELECT role_id FROM principal_roles WHERE principal_id=CAST(? AS SIGNED)
            UNION DISTINCT
            SELECT r.parent_role_id FROM roles r JOIN inherited i ON r.id=i.role_id
            WHERE r.parent_role_id IS NOT NULL
         )
         SELECT rp.role_id FROM inherited i JOIN role_permissions rp ON rp.role_id=i.role_id
         WHERE rp.action_id=CAST(? AS SIGNED) AND rp.resource_type=? AND rp.resource_id=CAST(? AS SIGNED)
         LIMIT 1`, [principal_id, action_id, resource_type, resource_id]);
    if (role) {
        target.role_id = String(role.role_id);
        return { allowed: true, reason: 'role_permission' };
    }
    const allowed = await checkAuthorisation(principal_id, action_id, resource_id, resource_type, db);
    return { allowed, reason: allowed ? 'valid_grant' : 'no_effective_grant' };
}
