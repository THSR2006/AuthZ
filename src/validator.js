import { z } from 'zod';

export const actionSchema = z.strictObject({
    name: z.string().trim().min(1).max(64),
    description: z.string().max(255).nullish()
});

export const principalSchema = z.strictObject({
    external_id: z.string().trim().min(1).max(128),
    principal_type: z.enum(['USER', 'SERVICE', 'AI_AGENT'])
});

export const idSchema = z.union([
    z.int().positive(),
    z.string().regex(/^[1-9]\d{0,18}$/).refine(
        value => value.length < 19 || value <= '9223372036854775807',
        'ID exceeds signed BIGINT range'
    )
]);

export const grantSchema = z.strictObject({
    grantor_id: idSchema,
    grantee_id: idSchema,
    action_id: idSchema,
    resource_id: idSchema,
    resource_type: z.string().trim().min(1).max(64),
    parent_grant_id: idSchema.nullable().default(null),
    can_delegate: z.boolean().default(false),
    expires_at: z.iso.datetime({ offset: true })
        .transform(value => Math.floor(Date.parse(value) / 1000))
        .refine(seconds => seconds > Math.floor(Date.now() / 1000) && seconds <= 2147483647,
            'Expected a future date within the MySQL TIMESTAMP range')
});

export const authoriseSchema = z.strictObject({
    principal_id: idSchema,
    action_id: idSchema,
    resource_id: idSchema,
    resource_type: z.string().trim().min(1).max(64)
});
const name = z.string().trim().min(1).max(64);
const resource = { resource_type: name, resource_id: idSchema };
export const roleSchema = z.strictObject({ name, parent_role_id: idSchema.nullable().default(null) });
export const membershipSchema = z.strictObject({ principal_id: idSchema });
export const permissionSchema = z.strictObject({ ...resource, action_id: idSchema });

const key = z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]{0,63}$/);
const scalar = z.union([z.boolean(), z.int(), z.string().max(256)]);
const attributes = z.record(key, scalar);
export const principalAttributes = z.strictObject({ attributes });
export const resourceAttributes = z.strictObject({ ...resource, attributes });

const field = z.string().regex(/^(principal|resource)\.[a-zA-Z][a-zA-Z0-9_]{0,63}$/);
const comparison = z.strictObject({
    field, op: z.enum(['eq', 'neq', 'gte', 'lte']),
    value: z.union([scalar, z.strictObject({ field })])
});
export const ruleSchema = z.strictObject({
    effect: z.enum(['ALLOW', 'DENY']),
    conditions: z.array(comparison).min(1).max(32)
});
export const policySchema = ruleSchema.extend({ name, action_id: idSchema, resource_type: name });
export const activationSchema = z.strictObject({ version: z.int().positive().max(4294967295).nullable() });
