import crypto from 'crypto';
import dotenv from 'dotenv';

dotenv.config();

function getJwtSecret(): string {
  const envSecret = process.env.JWT_SECRET;
  if (envSecret && envSecret.length >= 32) {
    return envSecret;
  }

  if (process.env.NODE_ENV === 'production') {
    throw new Error(
      'JWT_SECRET environment variable must be set in production and be at least 32 characters long. ' +
      'Generate one with: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"'
    );
  }

  const devSecret = crypto.randomBytes(32).toString('hex');
  console.warn(
    '[WARNING] JWT_SECRET not set or too short. Using a randomly generated secret for this session.\n' +
    'Tokens will be invalidated on server restart. Set JWT_SECRET in your .env file for persistent sessions.\n' +
    `Generated secret (add this to your .env): JWT_SECRET=${devSecret}`
  );
  return devSecret;
}

export const JWT_SECRET: string = getJwtSecret();
export const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '7d';
export const BCRYPT_ROUNDS = 12;
