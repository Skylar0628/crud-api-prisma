import { z } from 'zod'

export const registerDto = z.object({
    email: z.string().email(),
    password: z.string().min(8),
    name: z.string().optional() //非必要
});

export const loginDto = z.object({
    email: z.string().email(),
    password: z.string().min(1)
});