import express from 'express';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import { env } from './env.js';
import authRoutes from './routes/auth.js';

const app = express();

app.use(express.json());
app.use(cookieParser());
app.use(cors({
  origin: env.corsOrigin,
  credentials: true, // 前端要帶 cookie（refresh token）
}));

app.get('/health', (_, res) => res.json({ ok: true }));
app.use('/auth', authRoutes);

app.listen(env.port, () => {
  console.log(`API on http://localhost:${env.port}`);
});
