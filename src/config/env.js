import 'dotenv/config';

export const PORT = process.env.PORT;
export const DB_HOST = process.env.DB_HOST;
export const DB_USER = process.env.DB_USER;
export const DB_NAME = process.env.DB_NAME;
export const DB_PORT = process.env.DB_PORT;
export const DB_PASSWORD = process.env.DB_PASSWORD;
export const ADMIN_TOKEN = process.env.ADMIN_TOKEN;

export default {
    PORT,
    DB_HOST,
    DB_USER,
    DB_NAME,
    DB_PORT,
    DB_PASSWORD,
    ADMIN_TOKEN
};