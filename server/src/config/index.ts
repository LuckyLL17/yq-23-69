import dotenv from 'dotenv';

dotenv.config();

const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error(
    'JWT_SECRET must be set in environment variables and be at least 32 characters long. ' +
    'Please set a strong secret key in your .env file.'
  );
}

export const config = {
  jwtSecret: JWT_SECRET,
  jwtExpiresIn: '7d',
  port: process.env.PORT || 3001,
  bcryptSaltRounds: 10
} as const;

export const validatePassword = (password: string): { valid: boolean; message?: string } => {
  if (!password || password.length < 8) {
    return { valid: false, message: 'Password must be at least 8 characters long' };
  }

  if (/^\d+$/.test(password)) {
    return { valid: false, message: 'Password cannot contain only digits' };
  }

  if (!/[A-Za-z]/.test(password)) {
    return { valid: false, message: 'Password must contain at least one letter' };
  }

  if (!/[0-9]/.test(password)) {
    return { valid: false, message: 'Password must contain at least one digit' };
  }

  return { valid: true };
};
