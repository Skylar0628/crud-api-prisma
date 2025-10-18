import { Router } from 'express';;
import bcrypt from 'bcrypt';
import { prisma } from '../prisma.js';
import { authGuard, signAccessToken, signRefreshToken, verifyRefreshToken, refreshCookieOptions } from '../auth.js';
import { registerDto, loginDto } from '../dto/auth.dto.js';
import { RegisterUser, LoginUser } from '../service/auth.service.js';

const router = Router();

// 註冊
router.post('/register', async(req, res) => {
  try {
    const dto = registerDto.parse(req.body);
    const user = await RegisterUser(dto);
    return res.status(200).json({ 
      status: 200,
      data: {
        message: '註冊成功',
        user  
      }
    });
  } catch (e) {
    if (e?.name === "ZodError") {
      return res.status(400).json({ message: 'bad_request', error: e.issues });
    }
    if ( e?.status ) {
      return res.status(e.status).json({ message: e.message })
    }
    if (e?.code === "P2002") {
      return res.status(409).json({ message: 'email 無效' })
    }
    console.log(e)
    res.status(500).json({ message: '伺服器失效' })
  }
});

// 登入
router.post('/login', async (req, res) => {
  try {
    const dto = loginDto.parse(req.body);

    const {
      accessToken,
      refreshToken,
      user,
      accessTokenExpiresInSec,
    } = await LoginUser(dto)
    
    // 在 route 才設定 Cookie
    res.cookie('refresh_token', refreshToken, refreshCookieOptions);
    
    return res.json({
      accessToken,
      user,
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

// 用 refresh token 續期（Token Rotation）
router.post('/refresh', async (req, res) => {
  try {
    const token = req.cookies?.refresh_token;
    if (!token) return res.status(401).json({ message: '缺少 refresh token' });

    const payload = verifyRefreshToken(token); // 驗簽與過期檢查
    const user = await prisma.user.findUnique({ where: { id: payload.sub } });
    if (!user || !user.refreshTokenHash) return res.status(401).json({ message: '無效的使用者' });

    // 比對 DB 的雜湊（支援 token rotation）
    const match = await bcrypt.compare(token, user.refreshTokenHash);
    if (!match) return res.status(401).json({ message: 'refresh token 已失效' });

    // 簽發新的一對 token，並旋轉 refresh token（覆蓋舊 hash）
    const newAccess = signAccessToken({ sub: user.id, tv: user.tokenVersion });
    const newRefresh = signRefreshToken({ sub: user.id, tv: user.tokenVersion });
    const newHash = await bcrypt.hash(newRefresh, 12);

    await prisma.user.update({
      where: { id: user.id },
      data: { refreshTokenHash: newHash },
    });

    res.cookie('refresh_token', newRefresh, refreshCookieOptions);
    return res.json({ accessToken: newAccess, expiresIn: 15 * 60 });
  } catch {
    return res.status(401).json({ message: 'refresh token 無效或已過期' });
  }
});

// 登出：清除 cookie 與 DB 中的 refreshTokenHash
router.post('/logout', async (req, res) => {
  try {
    const token = req.cookies?.refresh_token;
    if (token) {
      // 找出 user，清掉 refreshTokenHash（選擇性：不找也可直接清 cookie）
      try {
        const payload = verifyRefreshToken(token);
        await prisma.user.update({
          where: { id: payload.sub },
          data: { refreshTokenHash: null, tokenVersion: { increment: 1 } }, // 也可增加版本，讓舊 access 全失效
        });
      } catch { /* ignore */ }
    }
    res.clearCookie('refresh_token', { path: '/auth/refresh' });
    return res.json({ message: '已登出' });
  } catch {
    return res.json({ message: '已登出' });
  }
});

// 範例：需要登入的 API
router.get('/me', authGuard, async (req, res) => {
  const me = await prisma.user.findUnique({
    where: { id: req.user.id },
    select: { id: true, email: true, name: true, createdAt: true },
  });
  return res.json({ user: me });
});

export default router;
