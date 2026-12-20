import { RequestError } from './audit.js';
import { timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { idSchema } from './validator.js';

function credentials() {
    const admin = (process.env.ADMIN_TOKEN ?? readFileSync('.authz-token', 'utf8')).trim();
    const entries = Object.entries(JSON.parse(process.env.PRINCIPAL_TOKENS ?? '{}'));
    const keys = new Map();
    for (const [id, token] of [['admin', admin], ...entries]) {
        if (keys.size) idSchema.parse(id);
        if (typeof token !== 'string' || !/^[a-zA-Z0-9_-]{32,128}$/.test(token) || keys.has(token)) {
            throw new Error('Use unique 32-128 character base64url tokens');
        }
        keys.set(token, id);
    }
    return keys;
}

let keys;
export function initAuth() {
    keys = credentials();
}

export function authenticate(req, res, next) {
    keys ??= credentials();
    const match = /^Bearer ([a-zA-Z0-9_-]{32,128})$/i.exec(req.get('Authorization') ?? '');
    if (match) {
        const supplied = Buffer.from(match[1]);
        for (const [token, id] of keys) {
            if (token.length === supplied.length && timingSafeEqual(Buffer.from(token), supplied)) {
                req.actor = id;
                return next();
            }
        }
    }
    res.set('WWW-Authenticate', 'Bearer');
    next(new RequestError(401, 'invalid_credentials', 'Invalid or missing credential'));
}
