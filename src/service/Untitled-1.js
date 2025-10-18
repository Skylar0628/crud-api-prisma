// routes.js
import { Router } from 'express';
import { ZodError } from 'zod';
import { loginDto } from './dtos/login.dto.js';
import { LoginUser, HttpError } from './service.js';

const router = Router();

// 你的 Cookie 設定（範例）
const refreshCookieOptions = {
  httpOnly: true,
  sameSite: 'lax',
  secure: process.env.NODE_ENV === 'production',
  path: '/auth',    // 你想限制的路徑
  maxAge: 7 * 24 * 60 * 60 * 1000, // 7 天
};

// 登入
router.post('/login', async (req, res) => {
  try {
    const dto = loginDto.parse(req.body);

    const {
      accessToken,
      refreshToken,
      user,
      accessTokenExpiresInSec,
    } = await LoginUser(dto);

    // 在 route 才設定 Cookie
    res.cookie('refresh_token', refreshToken, refreshCookieOptions);

    return res.json({
      accessToken,
      user,                         // 已淨化
      expiresIn: accessTokenExpiresInSec,
    });
  } catch (e) {
    if (e instanceof ZodError) {
      return res.status(400).json({ message: '輸入格式錯誤', errors: e.errors });
    }
    if (e instanceof HttpError) {
      return res.status(e.status).json({ message: e.message });
    }
    return res.status(400).json({ message: e?.message ?? 'Bad Request' });
  }
});

export default router;
