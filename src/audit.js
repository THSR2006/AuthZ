import pool from './config/db.js';

export class RequestError extends Error {
    constructor(status, reason, message, body) {
        super(message);
        this.status = status;
        this.reason = reason;
        this.body = body ?? { error: message };
    }
}

export function targetOf(data) {
    const fields = ['version', 'effect', 'parent_role_id', 'principal_id', 'principal_type', 'grantor_id', 'grantee_id', 'action_id',
        'resource_type', 'resource_id', 'parent_grant_id', 'can_delegate', 'expires_at'];
    return Object.fromEntries(fields.filter(key => Object.hasOwn(data, key)).map(key => [key, data[key]]));
}

async function record(db, req, status, outcome, reason, target) {
    await db.execute(
        `INSERT INTO audit_logs (actor, operation, outcome, reason, http_status, target)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [req.actor ?? 'anonymous', req.operation ?? 'unknown', outcome, reason, status, JSON.stringify(target)]
    );
}

function unavailable(res, error) {
    console.error('Audit unavailable', error.code ?? error.name);
    return res.status(503).json({ error: 'Audit unavailable' });
}

export async function audited(req, res, run) {
    const db = await pool.getConnection();
    let result;
    let logging = false;
    try {
        await db.beginTransaction();
        result = await run(db);
        logging = true;
        const target = { ...req.target };
        if (result.body?.id != null) target.id = String(result.body.id);
        await record(db, req, result.status, result.denied ? 'DENIED' : 'ALLOWED', result.reason, target);
        await db.commit();
    } catch (error) {
        try {
            await db.rollback();
        } catch (rollbackError) {
            db.destroy();
            return unavailable(res, rollbackError);
        }
        if (logging) return unavailable(res, error);
        throw error;
    } finally {
        db.release();
    }
    if (result.status === 204) return res.sendStatus(204);
    res.status(result.status).json(result.body);
}

function classify(error) {
    if (error instanceof RequestError) return error;
    if (error.code === 'ER_DUP_ENTRY') return new RequestError(409, 'duplicate', 'Already exists');
    if (['ER_NO_REFERENCED_ROW_2', 'ER_CHECK_CONSTRAINT_VIOLATED'].includes(error.code)) {
        return new RequestError(400, 'invalid_reference_or_expiration', 'Invalid reference or expiration');
    }
    if ([400, 413, 415].includes(error.status)) {
        return new RequestError(error.status, 'invalid_body', 'Invalid request body');
    }
    console.error('Request failed', error.code ?? error.name);
    return new RequestError(500, 'internal_error', 'Request failed');
}

export async function auditFailure(error, req, res, next) {
    if (res.headersSent)
        return next(error);

    const failure = classify(error);
    const denied = [401, 403].includes(failure.status);
    
    try {
        await record(pool, req, failure.status, denied ? 'DENIED' : 'FAILED', failure.reason, req.target ?? {});
    } catch (auditError) {
        return unavailable(res, auditError);
    }
    res.status(failure.status).json(failure.body);
}