import { clearCookie } from '../lib/auth.js';

export default function handler(req, res) {
  res.statusCode = 302;
  res.setHeader('Set-Cookie', clearCookie());
  res.setHeader('Location', '/login');
  res.end();
}
