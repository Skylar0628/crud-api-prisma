import jwt from 'jsonwebtoken';
import { env } from './env.js';

// 簽發accessToken
export const signAccessToken = (payload) => {
    return jwt.sign(payload, env.accessSecret, {expiresIn: '3m'})
};

// 簽發refreshToken
export const signRefreshToken = (payload) => {
    return jwt.sign(payload, env.refreshSecret, { expiresIn: '7d' })
};

// 驗證accessToken
export const verifyAccessToken = (token) => {
    return jwt.verify(token, env.accessSecret)
};

// 驗證refreshToken
export const verifyRefreshToken = (token) => {
    return jwt.verify(token, env.refreshSecret)
};

// 保護路由用的中介層
export const authGuard = (req, res, next) => {
 const auth = req.headers.authorization;
 if (!auth.startsWith('Bearer ')) return res.status(401).json({ message: '缺少 Bearer Token' });
 const token = auth.slice('Bearer '.length);
 try {
    const decoded = verifyAccessToken(token);
    req.user = { id: decoded.id };
    next();
 } catch (error) {
    return res.status(401).json({ message: "Access token 無效或已過期" })
 }
};

// 安全 Cookie 選項（存 refreshToken）
export const refreshCookieOptions = {
    httpOnly: true,
    secure: false,     
    sameSite: 'lax',             // 若跨網域且需要，可改 'none' 並搭配 secure:true
    path: '/auth/refresh',       // 只會跟著 refresh API
    maxAge: 7 * 24 * 60 * 60 * 1000, // 7 天
};
