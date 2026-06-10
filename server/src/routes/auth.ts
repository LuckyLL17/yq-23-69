import { Router } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import db from '../database';
import { authMiddleware, AuthRequest } from '../middleware/auth';
import { JWT_SECRET } from '../config';

const router = Router();

interface PasswordRule {
  pattern: RegExp;
  message: string;
}

const PASSWORD_RULES: PasswordRule[] = [
  { pattern: /.{8,}/, message: 'Password must be at least 8 characters long' },
  { pattern: /[A-Z]/, message: 'Password must contain at least one uppercase letter' },
  { pattern: /[a-z]/, message: 'Password must contain at least one lowercase letter' },
  { pattern: /[0-9]/, message: 'Password must contain at least one digit' },
  { pattern: /[^A-Za-z0-9]/, message: 'Password must contain at least one special character' },
];

function validatePassword(password: string): string | null {
  for (const rule of PASSWORD_RULES) {
    if (!rule.pattern.test(password)) {
      return rule.message;
    }
  }
  return null;
}

router.post('/register', async (req, res) => {
  const { username, email, password } = req.body;

  if (!username || !email || !password) {
    return res.status(400).json({ error: 'All fields are required' });
  }

  const passwordError = validatePassword(password);
  if (passwordError) {
    return res.status(400).json({ error: passwordError });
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
