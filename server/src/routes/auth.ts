import { Router } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import db from '../database';
import { authMiddleware, AuthRequest } from '../middleware/auth';

const router = Router();
const JWT_SECRET: string = (() => {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.trim().length < 16) {
    throw new Error(
      'JWT_SECRET environment variable must be set to a strong value (at least 16 characters). Refusing to start with a hardcoded fallback.'
    );
  }
  return secret;
})();

interface PasswordValidationResult {
  valid: boolean;
  message?: string;
}

const validatePasswordStrength = (password: string): PasswordValidationResult => {
  if (typeof password !== 'string' || password.length < 8) {
    return { valid: false, message: 'Password must be at least 8 characters long' };
  }
  if (password.length > 128) {
    return { valid: false, message: 'Password must be at most 128 characters long' };
  }
  if (!/[a-z]/.test(password)) {
    return { valid: false, message: 'Password must contain at least one lowercase letter' };
  }
  if (!/[A-Z]/.test(password)) {
    return { valid: false, message: 'Password must contain at least one uppercase letter' };
  }
  if (!/[0-9]/.test(password)) {
    return { valid: false, message: 'Password must contain at least one digit' };
  }
  if (!/[^A-Za-z0-9]/.test(password)) {
    return { valid: false, message: 'Password must contain at least one special character' };
  }
  if (/\s/.test(password)) {
    return { valid: false, message: 'Password must not contain whitespace characters' };
  }
  return { valid: true };
};

router.post('/register', async (req, res) => {
  const { username, email, password } = req.body;

  if (!username || !email || !password) {
    return res.status(400).json({ error: 'All fields are required' });
  }

  const passwordCheck = validatePasswordStrength(password);
  if (!passwordCheck.valid) {
    return res.status(400).json({ error: passwordCheck.message });
  }

  await db.read();

  const existingUser = db.data.users.find(u => u.email === email || u.username === username);
  if (existingUser) {
    return res.status(400).json({ error: 'Username or email already exists' });
  }

  const hashedPassword = await bcrypt.hash(password, 10);
  const newId = Math.max(0, ...db.data.users.map(u => u.id)) + 1;

  const newUser = {
    id: newId,
    username,
    email,
    password: hashedPassword,
    points: 100,
    role: 'user' as const,
    status: 'active' as const,
    created_at: new Date().toISOString()
  };

  db.data.users.push(newUser);

  const defaultWishlistId = Math.max(0, ...db.data.wishlists.map(w => w.id)) + 1;
  const defaultWishlist = {
    id: defaultWishlistId,
    user_id: newId,
    name: '默认心愿单',
    description: '我的收藏',
    is_default: true,
    created_at: new Date().toISOString()
  };
  db.data.wishlists.push(defaultWishlist);

  await db.write();

  const token = jwt.sign(
    { id: newId, username, email, role: 'user' },
    JWT_SECRET,
    { expiresIn: '7d' }
  );

  res.status(201).json({
    token,
    user: { 
      id: newId, 
      username, 
      email, 
      points: 100,
      role: 'user',
      status: 'active',
      avatar: undefined,
      bio: undefined,
      reading_tags: [],
      expertise_fields: [],
      shelf_style: 'grid'
    }
  });
});

router.post('/login', async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required' });
  }

  await db.read();
  const user = db.data.users.find(u => u.email === email);

  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  if (user.status === 'banned') {
    return res.status(403).json({ error: 'Account is banned' });
  }

  const token = jwt.sign(
    { id: user.id, username: user.username, email: user.email, role: user.role },
    JWT_SECRET,
    { expiresIn: '7d' }
  );

  res.json({
    token,
    user: {
      id: user.id,
      username: user.username,
      email: user.email,
      points: user.points,
      role: user.role,
      status: user.status,
      avatar: user.avatar,
      bio: user.bio,
      reading_tags: user.reading_tags || [],
      expertise_fields: user.expertise_fields || [],
      shelf_style: user.shelf_style || 'grid'
    }
  });
});

router.get('/me', authMiddleware, async (req: AuthRequest, res) => {
  if (!req.user) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  await db.read();
  const user = db.data.users.find(u => u.id === req.user!.id);

  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }

  if (user.status === 'banned') {
    return res.status(403).json({ error: 'Account is banned' });
  }

  res.json({
    id: user.id,
    username: user.username,
    email: user.email,
    points: user.points,
    role: user.role,
    status: user.status,
    avatar: user.avatar,
    bio: user.bio,
    reading_tags: user.reading_tags || [],
    expertise_fields: user.expertise_fields || [],
    shelf_style: user.shelf_style || 'grid'
  });
});

export default router;
