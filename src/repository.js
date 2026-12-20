import pool from './config/db.js';

export async function insertAction(name, description = null, db = pool) {
    const [result] = await db.execute(
        'INSERT INTO actions (name, description) VALUES (?, ?)',
        [name, description]
    );
    return result.insertId;
}

export async function insertPrincipal(externalId, principalType, db = pool) {
    const [result] = await db.execute(
        'INSERT INTO principals (external_id, principal_type) VALUES (?, ?)',
        [externalId, principalType]
    );
    return result.insertId;
}

function chain(delegated = false) {
    return `WITH RECURSIVE active_grants AS (
            SELECT g.id, g.grantor_id, g.grantee_id, g.parent_grant_id,
                   g.can_delegate, g.expires_at
            FROM permission_grants g
            JOIN principals recipient ON recipient.id = g.grantee_id
            JOIN principals issuer ON issuer.id = g.grantor_id
            WHERE g.action_id = CAST(? AS SIGNED)
              AND g.resource_id = CAST(? AS SIGNED)
              AND CAST(g.resource_type AS BINARY) = CAST(? AS BINARY)
              AND recipient.disabled_at IS NULL AND issuer.disabled_at IS NULL
              AND g.revoked_at IS NULL AND g.expires_at > CURRENT_TIMESTAMP
        ), grant_chain AS (
            SELECT id, grantor_id, parent_grant_id, expires_at
            FROM active_grants WHERE grantee_id = CAST(? AS SIGNED)
              ${delegated ? "AND id = CAST(? AS SIGNED) AND can_delegate = 1 AND expires_at >= FROM_UNIXTIME(?)" : ""}
            UNION DISTINCT
            SELECT p.id, p.grantor_id, p.parent_grant_id, p.expires_at
            FROM grant_chain c
            JOIN active_grants p ON p.id = c.parent_grant_id
              AND p.grantee_id = c.grantor_id
              AND p.can_delegate = 1 AND p.expires_at >= c.expires_at
        )`;
}

export async function checkAuthorisation(principalId, actionId, resourceId, resourceType, db = pool) {
    const [rows] = await db.execute(
        `${chain()} SELECT 1 FROM grant_chain WHERE parent_grant_id IS NULL LIMIT 1`,
        [actionId, resourceId, resourceType, principalId]
    );
    return rows.length > 0;
}

export async function insertGrant(g, db = pool) {
   
    const delegated = g.parent_grant_id !== null;
    const eligibility = delegated ? chain(true) : '';
    const params = delegated
        ? [g.action_id, g.resource_id, g.resource_type, g.grantor_id, g.parent_grant_id, g.expires_at]
        : [];
    const [result] = await db.execute(
        `INSERT INTO permission_grants
            (grantor_id, grantee_id, action_id, resource_id, resource_type,
             parent_grant_id, can_delegate, expires_at)
         ${eligibility}
         SELECT issuer.id, recipient.id, CAST(? AS SIGNED), CAST(? AS SIGNED), ?,
                CAST(? AS SIGNED), ?, FROM_UNIXTIME(?)
         FROM principals issuer CROSS JOIN principals recipient
         WHERE issuer.id = CAST(? AS SIGNED) AND recipient.id = CAST(? AS SIGNED)
           AND issuer.disabled_at IS NULL AND recipient.disabled_at IS NULL
           ${delegated ? 'AND EXISTS (SELECT 1 FROM grant_chain WHERE parent_grant_id IS NULL)' : ''}`,
        [...params, g.action_id, g.resource_id, g.resource_type, g.parent_grant_id,
        g.can_delegate, g.expires_at, g.grantor_id, g.grantee_id]
    );
    return result.affectedRows ? result.insertId : null;
}

export async function revokeGrant(id, actor, db = pool) {
    const [result] = await db.execute(
        `UPDATE permission_grants g JOIN principals p ON p.id = g.grantor_id
         SET g.revoked_at = COALESCE(g.revoked_at, CURRENT_TIMESTAMP)
         WHERE g.id = CAST(? AS SIGNED)
         ${actor === 'admin' ? '' : 'AND p.id = CAST(? AS SIGNED) AND p.disabled_at IS NULL'}`,
        actor === 'admin' ? [id] : [id, actor]
    );
    return result.affectedRows > 0;
}

export async function disablePrincipal(id, db = pool) {
    const [result] = await db.execute(
        'UPDATE principals SET disabled_at = COALESCE(disabled_at, NOW()) WHERE id = CAST(? AS SIGNED)', [id]
    );
    return result.affectedRows > 0;
}
