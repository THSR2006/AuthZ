import { readdir, readFile } from 'node:fs/promises';
import pool from '../src/config/db.js';

export async function migrate(db) {
    const dir = new URL('../database/migrations/', import.meta.url);
    const sortedFiles = (await readdir(dir)).filter(f => f.endsWith('.sql')).sort();

    for (const file of sortedFiles) {
        const sql = await readFile(new URL(file, dir), 'utf8');
        await db.query(sql.replace(/^CREATE TABLE (?!IF NOT EXISTS\b)/i, 'CREATE TABLE IF NOT EXISTS '));
    }
}

if (import.meta.main) {
    try {
        await migrate(pool);
        console.log('AuthZ tables ready');
    } finally {
        await pool.end();
    }
}
