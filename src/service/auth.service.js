import bcrypt from 'bcrypt';
import { prisma } from '../prisma.js';
import { env } from '../env.js';
import jwt from 'jsonwebtoken';
import { signAccessToken, signRefreshToken, refreshCookieOptions, verifyRefreshToken } from '../auth.js';


class HttpError extends Error {
   constructor( status, message ) {
     super(message)
     this.status = status
   } 
};

// 註冊
export const RegisterUser = async({email, password, name}) => {
  // 正規化
  const dto = email.trim().toLowerCase();
  const exsts = await prisma.user.findUnique({ where: {email:dto } });

  if (exsts) throw new HttpError(409), '此帳號已被註冊';

  const hash = await bcrypt.hash(password, 12);
  const user = await prisma.user.create({
    data: { email: dto , password: hash, name: name || null  },
    select: { id: true, email: true, name: true, createdAt: true }
  });
  
  return user; 
};

// 登入
export const LoginUser = async({email, password}) => {
    try {
        // EMAIL 正規化
        const normalizedEmail = email.trim().toLowerCase();

        const user = await prisma.user.findUnique({ where: { email: normalizedEmail } })
        if (!user) { throw new HttpError(401), '帳號錯誤' };

        // 密碼比對 (明碼 vs 雜湊)
        const ok = await bcrypt.compare(password, user.password);
        if (!ok) { throw new HttpError(401), '密碼錯誤' };

        // 簽發 token
        const accessToken = signAccessToken({ sub: user.id, tv: user.tokenVersion });
        const refreshToken = signRefreshToken({ sub: user.id, tv: user.tokenVersion});

        // 將 refreshToken 以雜湊形式存 DB（避免明文
        const refreshHash = await bcrypt.hash(refreshToken, 12);
        await prisma.user.update({
            where: { id: user.id },
            data: { refreshTokenHash: refreshHash}
        });

        return {
            accessToken,
            refreshToken,
            user: {
            id: user.id,
            email: user.email,
            name: user.name,
            },
            // 若前端需要 token 有效期可一併回傳秒數
            accessTokenExpiresInSec: 15 * 60,
        }

    } catch (e) {
        return res.status(400).json({ message: e?.message?? 'bad request' })
    }

};

// 登出
export const Logout = async(token) => {
  try {
    const payload = verifyRefreshToken(token);
   await prisma.user.update({
    where: { id: payload.sub },
    data: { refreshTokenHash: null, tokenVersion:  { increment: 1 }  }// 也可增加版本，讓舊 access 全失效
   })
  } catch (error) {
    
  }
}
