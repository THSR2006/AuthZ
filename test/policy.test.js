import test from 'node:test';
import assert from 'node:assert/strict';
import { matches } from '../src/policy.js';
import { ruleSchema } from '../src/validator.js';

test('attribute comparisons require present, typed values and all conditions', () => {
    const context = { principal: { level: 4, team: 'ops' }, resource: { team: 'ops' } };
    const compare = (op, value, field = 'principal.level') => matches([{ field, op, value }], context);
    assert.equal(compare('gte', 4), true);
    assert.equal(compare('lte', 3), false);
    assert.equal(compare('neq', 3), true);
    assert.equal(compare('neq', 3, 'resource.missing'), false);
    assert.equal(compare('eq', '4'), false);
    assert.equal(compare('eq', { field: 'resource.team' }, 'principal.team'), true);
    assert.equal(compare('eq', { field: 'resource.missing' }, 'principal.missing'), false);
    assert.equal(ruleSchema.safeParse({ effect: 'ALLOW', conditions: [] }).success, false);
    assert.equal(matches([{ field: 'principal.level', op: 'eq', value: 4 },
        { field: 'resource.team', op: 'eq', value: 'other' }], context), false);
});
