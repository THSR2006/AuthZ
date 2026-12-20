import { insertGrant } from './repository.js';
import { evaluatePolicies } from './policy.js';
import { RequestError } from './audit.js';

export function canActAs(actor, id) {
    return actor === 'admin' || actor === String(id);
}

async function wouldCycle(db, grant) {
    if (String(grant.grantor_id) === String(grant.grantee_id)) return true;
    // Serialize additions for this action before taking the transaction's first read snapshot.
    await db.execute('SELECT id FROM actions WHERE id=CAST(? AS SIGNED) FOR UPDATE', [grant.action_id]);
    const [rows] = await db.execute(
        `WITH RECURSIVE reachable AS (
           SELECT CAST(? AS SIGNED) AS principal_id
           UNION DISTINCT
           SELECT g.grantee_id FROM permission_grants g JOIN reachable r ON g.grantor_id=r.principal_id
           WHERE g.action_id=CAST(? AS SIGNED) AND g.resource_id=CAST(? AS SIGNED)
             AND CAST(g.resource_type AS BINARY)=CAST(? AS BINARY)
             AND g.revoked_at IS NULL AND g.expires_at > NOW()
         )
         SELECT 1 FROM reachable WHERE principal_id=CAST(? AS SIGNED) LIMIT 1`,
        [grant.grantee_id, grant.action_id, grant.resource_id, grant.resource_type, grant.grantor_id]);
    return rows.length > 0;
}

export async function issueGrant(actor, grant, db, target) {
    if (!canActAs(actor, grant.grantor_id)) return null;
    if (grant.parent_grant_id === null && actor !== 'admin') return null;
    if (await wouldCycle(db, grant)) {
        throw new RequestError(403, 'delegation_cycle', 'Circular delegation');
    }
    if (grant.parent_grant_id !== null) {
        const policy = await evaluatePolicies(db, { ...grant, principal_id: grant.grantor_id }, target);
        if (policy === 'policy_deny' || policy === 'inactive_or_unknown') return null;
    }
    return insertGrant(grant, db);
}
