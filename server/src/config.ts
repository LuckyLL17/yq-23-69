import crypto from 'crypto';

function getJwtSecret(): string {
  const envSecret = process.env.JWT_SECRET;

  if (envSecret) {
    return envSecret;
  }

  if (process.env.NODE_ENV === 'production') {
    throw new Error(
      'JWT_SECRET environment variable must be set in production. ' +
      'Refusing to use an insecure default secret.'
    );
  }

  const generated = crypto.randomBytes(64).toString('hex');
  console.warn(
    '[WARN] JWT_SECRET is not set. A random secret has been generated for development. ' +
    'This secret will change on every server restart. Set JWT_SECRET in your .env file for persistence.'
  );
  return generated;
}

export const JWT_SECRET: string = getJwtSecret();
