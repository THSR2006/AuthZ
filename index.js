import app from './src/app.js';
import { initAuth } from './src/auth.js';
import pool from './src/config/db.js';

initAuth();

await pool.query('SELECT 1');

const server = app.listen(Number(process.env.PORT || 3000), process.env.HOST || '127.0.0.1', () => {
    console.log(`AuthZ listening at http://127.0.0.1:${server.address().port}`);
});

for (const signal of ['SIGTERM', 'SIGINT']) {
    process.once(signal, () => server.close(() => pool.end()));
};