import { auditFailure, RequestError } from './audit.js';
import express from 'express';
import router from './routes.js';

const app = express();
app.disable('x-powered-by');
app.use(router);
app.use((req, res, next) => next(new RequestError(404, 'unknown_endpoint', 'Unknown endpoint')));
app.use(auditFailure);

export default app;
