import db from 'mysql2/promise';
import env from './env.js';

export const pool = db.createPool({
    host: env.DB_HOST,
    user: env.DB_USER,
    database: env.DB_NAME,
    port: env.DB_PORT,
    password: env.DB_PASSWORD,

    allowPublicKeyRetrieval: true,
    supportBigNumbers: true,
    timezone: "Z",
    connectionLimit: 16,
    waitForConnections: true,
    queueLimit: 128
});

export default pool;