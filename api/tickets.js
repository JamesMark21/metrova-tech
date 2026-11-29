import crypto from 'crypto';

const usedReferences = new Set();
const ipRequestLog = new Map();

export default function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed.' });
  }

  const clientIp =
    (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';
  const now = Date.now();
  const windowMs = 60 * 1000;
  const maxRequests = 5;

  const recentTimestamps = (ipRequestLog.get(clientIp) || []).filter(
    (ts) => now - ts < windowMs
  );

  if (recentTimestamps.length >= maxRequests) {
    return res
      .status(429)
      .json({ error: 'Too many requests. Please wait 1 minute.' });
  }

  recentTimestamps.push(now);
  ipRequestLog.set(clientIp, recentTimestamps);

  const { name, email, reference, packageName, amount } = req.body || {};

  const cleanName = typeof name === 'string' ? name.trim() : '';
  const cleanEmail = typeof email === 'string' ? email.trim() : '';
  const cleanRef = typeof reference === 'string' ? reference.trim() : '';
  const cleanPackage =
    typeof packageName === 'string' ? packageName.trim() : 'Basic';

  if (!cleanName || cleanName.length > 80) {
    return res.status(400).json({ error: 'Invalid client name.' });
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    return res.status(400).json({ error: 'Invalid email address.' });
  }

  if (!/^\d{13}$/.test(cleanRef)) {
    return res
      .status(400)
      .json({ error: 'GCash reference number must be 13 digits.' });
  }

  if (usedReferences.has(cleanRef)) {
    return res
      .status(409)
      .json({ error: 'This GCash reference number has already been used.' });
  }

  usedReferences.add(cleanRef);

  const ticketId =
    'MTV-' + crypto.randomBytes(3).toString('hex').toUpperCase();
  const signingSecret =
    process.env.TICKET_SIGNING_SECRET || 'metrova-default-secret';
  const signature = crypto
    .createHmac('sha256', signingSecret)
    .update(`${ticketId}:${cleanRef}:${cleanEmail}:${cleanPackage}`)
    .digest('hex')
    .slice(0, 16)
    .toUpperCase();

  return res.status(201).json({
    ok: true,
    ticketId,
    signature,
    status: 'PENDING_VERIFICATION',
    packageName: cleanPackage,
    amount: Number(amount) || 0,
    gcashAccount: 'JAMES MARK METILA (09269946110)'
  });
}
