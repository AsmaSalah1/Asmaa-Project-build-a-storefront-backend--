import jwt, { Secret } from 'jsonwebtoken';
import { User } from '../models/user';
import { NextFunction, Request, Response } from 'express';
import dotenv from 'dotenv';

dotenv.config();

const SECRET = process.env.TOKEN_KEY as Secret;

export const getTokenByUser = (user: User) => {
  return jwt.sign(
    { user_id: user.id },
    SECRET,
    { expiresIn: '1h' }
  );
};

export const verifyToken = (
  req: Request,
  res: Response,
  next: NextFunction
) => {
  if (!req.headers.authorization) {
    res.status(401).json({ error: 'Access denied, no token provided' });
    return;
  }

  try {
    const token = req.headers.authorization.split(' ')[1];
    const decoded = jwt.verify(token, SECRET);

    (req as any).user = decoded;

    next();
  } catch (error) {
    res.status(401).json({ error: 'Access denied, invalid token' });
  }
};