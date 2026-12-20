import { registerManagement } from './management.js';
import { decide } from './policy.js';
import express from 'express';
import { authenticate } from './auth.js';
import { insertAction, insertPrincipal, revokeGrant, disablePrincipal } from './repository.js';
import { canActAs, issueGrant } from './service.js';
import { actionSchema, principalSchema, grantSchema, authoriseSchema, idSchema } from './validator.js';

import { audited, RequestError, targetOf } from './audit.js';

const router = express.Router();
const parse = express.json({ limit: '16kb' });

function endpoint(path, operation, schema, handler, adminOnly = false) {
    router.post(path, (req, res, next) => {
        req.operation = operation;
        next();
    }, authenticate, parse, (req, res) => {
        if (req.params.id) {
            if (!idSchema.safeParse(req.params.id).success) {
                throw new RequestError(400, 'invalid_id', 'Invalid ID');
            }
            req.target = { id: req.params.id };
        }
        if (adminOnly && req.actor !== 'admin') {
            throw new RequestError(403, 'admin_required', 'Permission denied');
        }
        const parsed = schema?.safeParse(req.body);
        if (parsed && !parsed.success) {
            throw new RequestError(400, 'validation_failed', 'Invalid input', { errors: parsed.error.issues });
        }
        if (parsed) req.target = { ...req.target, ...targetOf(parsed.data) };
        return audited(req, res, db => handler(parsed?.data, req, db));
    });
}

function created(id) {
    return { status: 201, body: { id }, reason: 'created' };
}

endpoint('/actions', 'action.create', actionSchema, async (data, req, db) =>
    created(await insertAction(data.name, data.description, db)), true);

endpoint('/principals', 'principal.create', principalSchema, async (data, req, db) =>
    created(await insertPrincipal(data.external_id, data.principal_type, db)), true);

endpoint('/grants', 'grant.create', grantSchema, async (grant, req, db) => {
    const id = await issueGrant(req.actor, grant, db, req.target);
    if (id === null) throw new RequestError(403, 'grant_ineligible', 'Permission denied');
    return created(id);
});

endpoint('/grants/:id/revoke', 'grant.revoke', null, async (_, req, db) => {
    if (!await revokeGrant(req.params.id, req.actor, db)) {
        throw new RequestError(404, 'grant_unavailable', 'Grant unavailable');
    }
    return { status: 204, reason: 'revoked' };
});

endpoint('/principals/:id/disable', 'principal.disable', null, async (_, req, db) => {
    if (!await disablePrincipal(req.params.id, db)) {
        throw new RequestError(404, 'unknown_principal', 'Unknown principal');
    }
    return { status: 204, reason: 'disabled' };
}, true);

for (const [path, key] of [['/check', 'allowed'], ['/authorise', 'authorised']]) {
    endpoint(path, 'permission.check', authoriseSchema, async (scope, req, db) => {
        const { principal_id } = scope;
        if (!canActAs(req.actor, principal_id)) {
            throw new RequestError(403, 'actor_mismatch', 'Permission denied');
        }
        const { allowed, reason } = await decide(db, scope, req.target);
        return {
            status: 200, body: { [key]: allowed }, denied: !allowed,
            reason
        };
    });
}

registerManagement(endpoint);
export default router;
