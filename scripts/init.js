import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import 'dotenv/config';

if (!process.env.ADMIN_TOKEN) {
    try {
        writeFileSync('.authz-token', randomBytes(32).toString('hex'), {
            mode: 0o600,
            flag: 'wx'
        });
        console.log('Created .authz-token');
    } catch (error) {
        if (error.code !== 'EEXIST') throw error;
    }
}
