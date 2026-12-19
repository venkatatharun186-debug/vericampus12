import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { adminAuth } from './src/lib/firebase-admin.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

const firebaseConfig = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'firebase-applet-config.json'), 'utf8'),
) as { projectId: string; firestoreDatabaseId: string; appId?: string };

// Deterministic project-scoped fallback keys when env vars are unset so deploys & multi-instance Cloud Run
// keep existing AES-256-GCM biometric templates decryptable and HMAC tokens verifiable across instances.
const DETERMINISTIC_TOKEN_SECRET = crypto
  .createHash('sha256')
  .update(`vericampus-token:${firebaseConfig.projectId}:${firebaseConfig.firestoreDatabaseId}:${firebaseConfig.appId || ''}`)
  .digest();
const DETERMINISTIC_BIOMETRIC_KEY = crypto
  .createHash('sha256')
  .update(`vericampus-biometric:${firebaseConfig.projectId}:${firebaseConfig.firestoreDatabaseId}:${firebaseConfig.appId || ''}`)
  .digest();

function getTokenSecret(): Buffer {
  const configured = process.env.VERIFICATION_TOKEN_SECRET;
  if (configured && configured.trim().length >= 16) {
    return crypto.createHash('sha256').update(configured).digest();
  }
  return DETERMINISTIC_TOKEN_SECRET;
}

function getBiometricKey(): Buffer {
  const configured = process.env.BIOMETRIC_ENCRYPTION_KEY;
  if (configured && configured.trim().length >= 8) {
    return crypto.createHash('sha256').update(configured).digest();
  }
  return DETERMINISTIC_BIOMETRIC_KEY;
}

let configurableFaceThreshold = Math.min(
  0.95,
  Math.max(0.55, Number(process.env.FACE_SIMILARITY_THRESHOLD) || 0.78),
);

let configurablePadThresholds = {
  minTemporalVariance: 0.005,
  minDepthParallax: 0.03,
  minQualityScore: 0.25,
};

interface AuthRequest extends Request {
  user?: DecodedIdToken;
  rawToken?: string;
}

function readFirestoreNumber(field: { doubleValue?: number; integerValue?: string } | undefined): number | null {
  if (!field) return null;
  if (typeof field.doubleValue === 'number' && Number.isFinite(field.doubleValue)) {
    return field.doubleValue;
  }
  if (typeof field.integerValue === 'string' && field.integerValue !== '') {
    const parsed = Number(field.integerValue);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

async function verifyCallerIsAdmin(uid: string, email: string | undefined, rawToken: string): Promise<boolean> {
  if (email?.toLowerCase() === 'harikam500@gmail.com') return true;
  try {
    const url = `https://firestore.googleapis.com/v1/projects/${firebaseConfig.projectId}/databases/${firebaseConfig.firestoreDatabaseId}/documents/admins/${encodeURIComponent(uid)}`;
    const res = await fetch(url, {
      headers: { Authorization: `Bearer ${rawToken}` },
    });
    if (!res.ok) return false;
    const doc = (await res.json()) as { fields?: { status?: { stringValue?: string } } };
    return doc.fields?.status?.stringValue === 'ACTIVE';
  } catch {
    return false;
  }
}

let lastSecuritySyncAt = 0;
async function syncSecurityThresholdsFromFirestore(rawToken: string, force = false): Promise<void> {
  if (!force && Date.now() - lastSecuritySyncAt < 15_000) return;
  try {
    const url = `https://firestore.googleapis.com/v1/projects/${firebaseConfig.projectId}/databases/${firebaseConfig.firestoreDatabaseId}/documents/system_config/security`;
    const res = await fetch(url, {
      headers: { Authorization: `Bearer ${rawToken}` },
    });
    if (!res.ok) return;
    const doc = (await res.json()) as {
      fields?: {
        faceSimilarityThreshold?: { doubleValue?: number; integerValue?: string };
        minTemporalVariance?: { doubleValue?: number; integerValue?: string };
        minDepthParallax?: { doubleValue?: number; integerValue?: string };
        minQualityScore?: { doubleValue?: number; integerValue?: string };
      };
    };
    const sim = readFirestoreNumber(doc.fields?.faceSimilarityThreshold);
    const tv = readFirestoreNumber(doc.fields?.minTemporalVariance);
    const dp = readFirestoreNumber(doc.fields?.minDepthParallax);
    const qs = readFirestoreNumber(doc.fields?.minQualityScore);
    if (sim !== null && sim >= 0.55 && sim <= 0.96) {
      configurableFaceThreshold = Number(sim.toFixed(3));
    }
    if (tv !== null && tv >= 0.001 && tv <= 0.1) {
      configurablePadThresholds.minTemporalVariance = tv;
    }
    if (dp !== null && dp >= 0.01 && dp <= 0.3) {
      configurablePadThresholds.minDepthParallax = dp;
    }
    if (qs !== null && qs >= 0.15 && qs <= 0.85) {
      configurablePadThresholds.minQualityScore = qs;
    }
    lastSecuritySyncAt = Date.now();
  } catch {
    // retain current server thresholds if Firestore REST lookup fails transiently
  }
}

// Sliding-window rate limiter
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
function rateLimit(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = `${req.ip || 'unknown'}:${req.path}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key);
    if (!bucket || now > bucket.resetAt) {
      rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    if (bucket.count >= maxRequests) {
      res.status(429).json({
        error: 'Too many verification requests. Please wait a moment before retrying.',
      });
      return;
    }
    bucket.count += 1;
    next();
  };
}

// Server-side Asia/Kolkata time helpers
function getKolkataTimeInfo() {
  const now = new Date();
  const dateParts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Kolkata',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).formatToParts(now);

  const timeParts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Kolkata',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).formatToParts(now);

  const weekdayStr = new Intl.DateTimeFormat('en-US', {
    timeZone: 'Asia/Kolkata',
    weekday: 'short',
  }).format(now);

  const weekdayMap: Record<string, number> = {
    Sun: 0,
    Mon: 1,
    Tue: 2,
    Wed: 3,
    Thu: 4,
    Fri: 5,
    Sat: 6,
  };

  const getPart = (parts: Intl.DateTimeFormatPart[], type: string) =>
    parts.find((p) => p.type === type)?.value || '00';

  const date = `${getPart(dateParts, 'year')}-${getPart(dateParts, 'month')}-${getPart(dateParts, 'day')}`;
  const hh = getPart(timeParts, 'hour');
  const mm = getPart(timeParts, 'minute');
  const ss = getPart(timeParts, 'second');

  return {
    timezone: 'Asia/Kolkata' as const,
    date,
    time: `${hh}:${mm}`,
    timeWithSeconds: `${hh}:${mm}:${ss}`,
    dayOfWeek: weekdayMap[weekdayStr] ?? now.getDay(),
    iso: now.toISOString(),
  };
}

function toMinutes(hhmm: string): number {
  const [h, m] = hhmm.split(':').map(Number);
  return h * 60 + m;
}

function validateSessionWindow(session: {
  sessionDate: string;
  startTime: string;
  endTime: string;
  status: string;
}) {
  const server = getKolkataTimeInfo();
  if (session.status === 'CANCELLED') {
    return { permitted: false, state: 'CANCELLED', message: 'This attendance session was cancelled.', server };
  }
  if (session.status === 'CLOSED') {
    return { permitted: false, state: 'CLOSED', message: 'Attendance window is closed by faculty.', server };
  }
  if (session.sessionDate !== server.date) {
    if (session.sessionDate > server.date) {
      return { permitted: false, state: 'NOT_OPEN', message: `Attendance opens on ${session.sessionDate} at ${session.startTime} IST.`, server };
    }
    return { permitted: false, state: 'CLOSED', message: `Attendance window for ${session.sessionDate} has ended.`, server };
  }
  const nowMin = toMinutes(server.time);
  const startMin = toMinutes(session.startTime);
  const endMin = toMinutes(session.endTime);

  if (nowMin < startMin) {
    return {
      permitted: false,
      state: 'NOT_OPEN',
      message: `Attendance not yet open. Window begins at ${session.startTime} IST.`,
      server,
    };
  }
  if (nowMin >= endMin) {
    return {
      permitted: false,
      state: 'CLOSED',
      message: `Attendance closed at ${session.endTime} IST.`,
      server,
    };
  }
  return {
    permitted: true,
    state: 'OPEN',
    message: `Attendance window is open until ${session.endTime} IST.`,
    server,
  };
}

// HMAC-signed short-lived single-use token helpers
function signVerificationToken(payload: Record<string, unknown>): string {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getTokenSecret())
    .update(body)
    .digest('base64url');
  return `${body}.${sig}`;
}

function verifySignedToken<T extends Record<string, unknown>>(token: string): T | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', getTokenSecret())
    .update(body)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const decoded = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as T;
    if (typeof decoded.expiresAt === 'number' && Date.now() > decoded.expiresAt) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

// Single-use nonces, active liveness challenges, and 15-second QR attendance sessions
const QR_VALIDITY_MS = 15_000;
interface QrAttendanceSession {
  qrId: string;
  shortCode: string;
  token: string;
  sessionId: string;
  classId: string;
  subjectId: string;
  classroomId: string;
  createdByUid: string;
  issuedAt: number;
  expiresAt: number;
  presentStudentIds: Set<string>;
}
const activeQrSessions = new Map<string, QrAttendanceSession>();
const qrCodeToId = new Map<string, string>();

const usedTokenNonces = new Set<string>();
interface ChallengeSession {
  challengeId: string;
  uid: string;
  studentId: string;
  sessionId: string;
  classroomId: string;
  sequence: Array<'BLINK_EYES' | 'TURN_LEFT' | 'TURN_RIGHT' | 'LOOK_STRAIGHT'>;
  issuedAt: number;
  expiresAt: number;
  consumed: boolean;
}
const activeChallenges = new Map<string, ChallengeSession>();

function shuffleChallenges(): Array<'BLINK_EYES' | 'TURN_LEFT' | 'TURN_RIGHT' | 'LOOK_STRAIGHT'> {
  const items: Array<'BLINK_EYES' | 'TURN_LEFT' | 'TURN_RIGHT' | 'LOOK_STRAIGHT'> = [
    'BLINK_EYES',
    'TURN_LEFT',
    'TURN_RIGHT',
    'LOOK_STRAIGHT',
  ];
  for (let i = items.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [items[i], items[j]] = [items[j], items[i]];
  }
  return items;
}

// Auth middleware using Firebase ID token verification (no IAM required)
const requireFirebaseAuth = async (
  req: AuthRequest,
  res: Response,
  next: NextFunction,
): Promise<void> => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Empty authentication token.' });
    return;
  }
  try {
    const decoded = await adminAuth.verifyIdToken(token);
    if (!decoded.email_verified) {
      res.status(403).json({ error: 'Verified email account is required.' });
      return;
    }
    req.user = decoded;
    req.rawToken = token;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired session token. Please sign in again.' });
  }
};

function cosineSimilarity(a: number[], b: number[]): number {
  if (a.length !== b.length || a.length === 0) return 0;
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  if (denom === 0) return 0;
  return dot / denom;
}

function encryptEmbedding(embedding: number[]): {
  encryptedEmbedding: string;
  iv: string;
  authTag: string;
} {
  const key = getBiometricKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(embedding), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    encryptedEmbedding: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
  };
}

function decryptEmbedding(
  encryptedEmbedding: string,
  ivB64: string,
  authTagB64: string,
): number[] {
  const key = getBiometricKey();
  const iv = Buffer.from(ivB64, 'base64');
  const authTag = Buffer.from(authTagB64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(encryptedEmbedding, 'base64')),
    decipher.final(),
  ]);
  return JSON.parse(decrypted.toString('utf8')) as number[];
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '2mb' }));

  // Health & Server Time (Asia/Kolkata)
  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      mode: IS_PROD ? 'production' : 'development',
      projectId: firebaseConfig.projectId,
      timezone: 'Asia/Kolkata',
      serverTime: getKolkataTimeInfo(),
    });
  });

  app.get('/api/time/server', (_req, res) => {
    res.json(getKolkataTimeInfo());
  });

  // Password hashing & verification for USN credentials
  app.post('/api/auth/hash-password', requireFirebaseAuth, rateLimit(30, 60_000), (req: AuthRequest, res) => {
    const { password } = req.body as { password?: string };
    if (typeof password !== 'string' || password.length < 6 || password.length > 128) {
      res.status(400).json({ error: 'Password must be between 6 and 128 characters.' });
      return;
    }
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(password, salt, 64).toString('hex');
    res.json({ passwordHash: `scrypt$${salt}$${derived}` });
  });

  app.post('/api/auth/verify-password', requireFirebaseAuth, rateLimit(20, 60_000), (req: AuthRequest, res) => {
    const { password, passwordHash } = req.body as { password?: string; passwordHash?: string };
    if (typeof password !== 'string' || typeof passwordHash !== 'string') {
      res.status(400).json({ error: 'Password and hash are required.' });
      return;
    }
    const parts = passwordHash.split('$');
    if (parts.length !== 3 || parts[0] !== 'scrypt') {
      res.status(400).json({ error: 'Unsupported password hash format.' });
      return;
    }
    const [, salt, storedHex] = parts;
    const derived = crypto.scryptSync(password, salt, 64);
    const stored = Buffer.from(storedHex, 'hex');
    const match = derived.length === stored.length && crypto.timingSafeEqual(derived, stored);
    if (!match) {
      res.status(401).json({ valid: false, error: 'Incorrect password.' });
      return;
    }
    res.json({ valid: true });
  });

  // Security threshold configuration endpoint
  app.get('/api/config/security', requireFirebaseAuth, async (req: AuthRequest, res) => {
    if (req.rawToken) {
      await syncSecurityThresholdsFromFirestore(req.rawToken, true);
    }
    res.json({
      faceSimilarityThreshold: configurableFaceThreshold,
      padThresholds: configurablePadThresholds,
      modelVersion: 'mediapipe-arcface-hybrid-v1.0',
      timezone: 'Asia/Kolkata',
    });
  });

  app.post('/api/config/security', requireFirebaseAuth, async (req: AuthRequest, res) => {
    const isAdminUser = await verifyCallerIsAdmin(
      req.user!.uid,
      req.user!.email,
      req.rawToken || '',
    );
    if (!isAdminUser) {
      res.status(403).json({ error: 'Administrator privileges are required to update security thresholds.' });
      return;
    }

    const { faceSimilarityThreshold, padThresholds } = req.body as {
      faceSimilarityThreshold?: number;
      padThresholds?: Partial<typeof configurablePadThresholds>;
    };
    if (typeof faceSimilarityThreshold === 'number') {
      if (!Number.isFinite(faceSimilarityThreshold) || faceSimilarityThreshold < 0.55 || faceSimilarityThreshold > 0.96) {
        res.status(400).json({ error: 'Cosine similarity threshold must be between 0.55 and 0.96.' });
        return;
      }
      configurableFaceThreshold = Number(faceSimilarityThreshold.toFixed(3));
    }
    if (padThresholds) {
      if (typeof padThresholds.minTemporalVariance === 'number') {
        if (!Number.isFinite(padThresholds.minTemporalVariance) || padThresholds.minTemporalVariance < 0.001 || padThresholds.minTemporalVariance > 0.1) {
          res.status(400).json({ error: 'PAD motion variance must be between 0.001 and 0.1.' });
          return;
        }
        configurablePadThresholds.minTemporalVariance = padThresholds.minTemporalVariance;
      }
      if (typeof padThresholds.minDepthParallax === 'number') {
        if (!Number.isFinite(padThresholds.minDepthParallax) || padThresholds.minDepthParallax < 0.01 || padThresholds.minDepthParallax > 0.3) {
          res.status(400).json({ error: 'PAD 3D depth parallax must be between 0.01 and 0.3.' });
          return;
        }
        configurablePadThresholds.minDepthParallax = padThresholds.minDepthParallax;
      }
      if (typeof padThresholds.minQualityScore === 'number') {
        if (!Number.isFinite(padThresholds.minQualityScore) || padThresholds.minQualityScore < 0.15 || padThresholds.minQualityScore > 0.85) {
          res.status(400).json({ error: 'Minimum image quality score must be between 0.15 and 0.85.' });
          return;
        }
        configurablePadThresholds.minQualityScore = padThresholds.minQualityScore;
      }
    }
    lastSecuritySyncAt = Date.now();
    res.json({
      faceSimilarityThreshold: configurableFaceThreshold,
      padThresholds: configurablePadThresholds,
    });
  });

  // Attendance Time Window Validation (Step 3)
  app.post('/api/attendance/validate-window', requireFirebaseAuth, (req: AuthRequest, res) => {
    const { sessionDate, startTime, endTime, status } = req.body as {
      sessionDate?: string;
      startTime?: string;
      endTime?: string;
      status?: string;
    };
    if (!sessionDate || !startTime || !endTime || !status) {
      res.status(400).json({ error: 'Session date, startTime, endTime, and status are required.' });
      return;
    }
    const result = validateSessionWindow({ sessionDate, startTime, endTime, status });
    res.json(result);
  });

  // Step 5: Classroom BLE Beacon Verification
  app.post('/api/beacon/verify', requireFirebaseAuth, rateLimit(30, 60_000), (req: AuthRequest, res) => {
    const uid = req.user!.uid;
    const {
      studentId,
      session,
      expectedBeacon,
      detectedBeacon,
    } = req.body as {
      studentId?: string;
      session?: {
        id: string;
        classroomId: string;
        sessionDate: string;
        startTime: string;
        endTime: string;
        status: string;
      };
      expectedBeacon?: {
        uuid: string;
        major: number;
        minor: number;
        rssiThreshold: number;
      };
      detectedBeacon?: {
        uuid: string;
        major: number;
        minor: number;
        rssi: number;
        platform?: string;
      };
    };

    if (!studentId || !session || !expectedBeacon || !detectedBeacon) {
      res.status(400).json({ error: 'Missing required beacon verification payload.' });
      return;
    }

    const windowCheck = validateSessionWindow(session);
    if (!windowCheck.permitted) {
      res.status(403).json({
        verified: false,
        failedStage: 'TIME_WINDOW',
        error: windowCheck.message,
      });
      return;
    }

    const uuidMatches =
      detectedBeacon.uuid.trim().toLowerCase() === expectedBeacon.uuid.trim().toLowerCase();
    const majorMatches = Number(detectedBeacon.major) === Number(expectedBeacon.major);
    const minorMatches = Number(detectedBeacon.minor) === Number(expectedBeacon.minor);

    if (!uuidMatches || !majorMatches || !minorMatches) {
      res.status(403).json({
        verified: false,
        failedStage: 'BEACON_MISMATCH',
        error: `Wrong classroom beacon detected (Major ${detectedBeacon.major}, Minor ${detectedBeacon.minor}). Expected Major ${expectedBeacon.major}, Minor ${expectedBeacon.minor}.`,
      });
      return;
    }

    if (Number(detectedBeacon.rssi) < Number(expectedBeacon.rssiThreshold)) {
      res.status(403).json({
        verified: false,
        failedStage: 'BEACON_RSSI_WEAK',
        error: `Signal too weak (${detectedBeacon.rssi} dBm; threshold ${expectedBeacon.rssiThreshold} dBm). Move closer inside the classroom.`,
      });
      return;
    }

    const nonce = crypto.randomUUID();
    const expiresAt = Date.now() + 180_000; // 3 minutes to complete liveness + face match
    const beaconToken = signVerificationToken({
      type: 'BEACON_VERIFIED',
      uid,
      studentId,
      sessionId: session.id,
      classroomId: session.classroomId,
      rssi: Number(detectedBeacon.rssi),
      nonce,
      expiresAt,
    });

    res.json({
      verified: true,
      beaconToken,
      rssi: Number(detectedBeacon.rssi),
      expiresAt,
    });
  });

  // 15-Second QR Code Attendance Endpoints
  app.post('/api/qr/generate', requireFirebaseAuth, rateLimit(30, 60_000), (req: AuthRequest, res) => {
    const uid = req.user!.uid;
    const { sessionId, classId, subjectId, classroomId } = req.body as {
      sessionId?: string;
      classId?: string;
      subjectId?: string;
      classroomId?: string;
    };

    if (!sessionId || !classId || !subjectId || !classroomId) {
      res.status(400).json({ error: 'sessionId, classId, subjectId, and classroomId are required.' });
      return;
    }

    // Prune stale QR sessions older than 10 minutes
    const now = Date.now();
    for (const [id, qr] of activeQrSessions.entries()) {
      if (now > qr.expiresAt + 600_000) {
        qrCodeToId.delete(qr.shortCode);
        activeQrSessions.delete(id);
      }
    }

    const qrId = `qr_${crypto.randomUUID()}`;
    const shortCode = String(crypto.randomInt(100000, 999999));
    const issuedAt = now;
    const expiresAt = issuedAt + QR_VALIDITY_MS;

    const token = signVerificationToken({
      type: 'QR_ATTENDANCE',
      qrId,
      shortCode,
      sessionId,
      classId,
      subjectId,
      classroomId,
      createdByUid: uid,
      issuedAt,
      expiresAt,
    });

    const qrPayload = JSON.stringify({
      v: 1,
      type: 'VERICAMPUS_QR',
      qrId,
      sessionId,
      classId,
      token,
      expiresAt,
    });

    activeQrSessions.set(qrId, {
      qrId,
      shortCode,
      token,
      sessionId,
      classId,
      subjectId,
      classroomId,
      createdByUid: uid,
      issuedAt,
      expiresAt,
      presentStudentIds: new Set<string>(),
    });
    qrCodeToId.set(shortCode, qrId);

    res.json({
      qrId,
      shortCode,
      token,
      qrPayload,
      sessionId,
      classId,
      issuedAt,
      expiresAt,
      durationSeconds: 15,
    });
  });

  app.get('/api/qr/status/:qrId', requireFirebaseAuth, (req: AuthRequest, res) => {
    const qrId = req.params.qrId;
    const qr = activeQrSessions.get(qrId);
    if (!qr) {
      res.status(404).json({ error: 'QR session not found.' });
      return;
    }
    const remainingMs = Math.max(0, qr.expiresAt - Date.now());
    res.json({
      qrId: qr.qrId,
      sessionId: qr.sessionId,
      classId: qr.classId,
      issuedAt: qr.issuedAt,
      expiresAt: qr.expiresAt,
      remainingMs,
      expired: remainingMs === 0,
      presentStudentIds: Array.from(qr.presentStudentIds),
    });
  });

  app.post('/api/qr/verify', requireFirebaseAuth, rateLimit(60, 60_000), (req: AuthRequest, res) => {
    const uid = req.user!.uid;
    const { qrInput, studentId, classId } = req.body as {
      qrInput?: string;
      studentId?: string;
      classId?: string;
    };

    if (!qrInput || !studentId || !classId) {
      res.status(400).json({ error: 'Scanned QR data, studentId, and classId are required.' });
      return;
    }

    const trimmed = qrInput.trim();
    let token: string | null = null;
    let qrId: string | null = null;

    if (/^\d{6}$/.test(trimmed)) {
      const mappedId = qrCodeToId.get(trimmed);
      if (mappedId) {
        const mapped = activeQrSessions.get(mappedId);
        if (mapped) {
          token = mapped.token;
          qrId = mapped.qrId;
        }
      }
      if (!token) {
        res.status(403).json({
          verified: false,
          error: 'Invalid or expired 6-digit QR attendance code.',
        });
        return;
      }
    } else {
      try {
        const parsed = JSON.parse(trimmed) as { token?: string; qrId?: string };
        if (typeof parsed.token === 'string') token = parsed.token;
        if (typeof parsed.qrId === 'string') qrId = parsed.qrId;
      } catch {
        token = trimmed;
      }
    }

    if (!token) {
      res.status(400).json({ verified: false, error: 'Could not read QR attendance token.' });
      return;
    }

    const decoded = verifySignedToken<{
      type: string;
      qrId: string;
      shortCode: string;
      sessionId: string;
      classId: string;
      subjectId: string;
      classroomId: string;
      issuedAt: number;
      expiresAt: number;
    }>(token);

    if (!decoded || decoded.type !== 'QR_ATTENDANCE') {
      res.status(403).json({
        verified: false,
        failedStage: 'QR_EXPIRED_OR_INVALID',
        error: 'QR code expired (15-second limit) or is invalid. You have been marked ABSENT unless faculty re-opens attendance.',
      });
      return;
    }

    const now = Date.now();
    if (now > decoded.expiresAt || now - decoded.issuedAt > QR_VALIDITY_MS + 1000) {
      res.status(403).json({
        verified: false,
        failedStage: 'QR_EXPIRED',
        error: 'QR code expired (valid for 15 seconds only). Attendance window is closed.',
      });
      return;
    }

    if (decoded.classId !== classId) {
      res.status(403).json({
        verified: false,
        failedStage: 'WRONG_CLASS',
        error: 'This QR code belongs to a different class/section.',
      });
      return;
    }

    const active = activeQrSessions.get(qrId || decoded.qrId);
    if (active) {
      active.presentStudentIds.add(studentId);
    }

    const verificationReceipt = signVerificationToken({
      type: 'QR_ATTENDANCE_RECEIPT',
      uid,
      studentId,
      sessionId: decoded.sessionId,
      classId: decoded.classId,
      subjectId: decoded.subjectId,
      qrId: decoded.qrId,
      verifiedAt: new Date(now).toISOString(),
      expiresAt: now + 60_000,
    });

    res.json({
      verified: true,
      sessionId: decoded.sessionId,
      classId: decoded.classId,
      subjectId: decoded.subjectId,
      classroomId: decoded.classroomId,
      verifiedAt: new Date(now).toISOString(),
      verificationReceipt,
    });
  });

  // Step 6: Start Randomized Liveness Challenge
  app.post('/api/liveness/start', requireFirebaseAuth, rateLimit(25, 60_000), async (req: AuthRequest, res) => {
    if (req.rawToken) {
      await syncSecurityThresholdsFromFirestore(req.rawToken);
    }
    const uid = req.user!.uid;
    const { studentId, sessionId, classroomId, beaconToken } = req.body as {
      studentId?: string;
      sessionId?: string;
      classroomId?: string;
      beaconToken?: string;
    };

    if (!studentId || !sessionId || !classroomId || !beaconToken) {
      res.status(400).json({ error: 'Beacon verification token and session details are required.' });
      return;
    }

    const decodedBeacon = verifySignedToken<{
      type: string;
      uid: string;
      studentId: string;
      sessionId: string;
      classroomId: string;
      nonce: string;
      expiresAt: number;
    }>(beaconToken);

    if (
      !decodedBeacon ||
      decodedBeacon.type !== 'BEACON_VERIFIED' ||
      decodedBeacon.uid !== uid ||
      decodedBeacon.studentId !== studentId ||
      decodedBeacon.sessionId !== sessionId ||
      decodedBeacon.classroomId !== classroomId
    ) {
      res.status(403).json({ error: 'Invalid or expired classroom beacon token. Please re-verify beacon.' });
      return;
    }

    const challengeId = `chl_${crypto.randomUUID()}`;
    const sequence = shuffleChallenges();
    const issuedAt = Date.now();
    const expiresAt = issuedAt + 90_000; // 90 seconds short server-issued expiry

    activeChallenges.set(challengeId, {
      challengeId,
      uid,
      studentId,
      sessionId,
      classroomId,
      sequence,
      issuedAt,
      expiresAt,
      consumed: false,
    });

    // Clean stale challenges
    for (const [key, ch] of activeChallenges.entries()) {
      if (Date.now() > ch.expiresAt + 60_000) {
        activeChallenges.delete(key);
      }
    }

    const challengeToken = signVerificationToken({
      type: 'LIVENESS_CHALLENGE',
      challengeId,
      uid,
      studentId,
      sessionId,
      classroomId,
      sequence,
      issuedAt,
      expiresAt,
    });

    res.json({
      challengeId,
      challengeToken,
      sequence,
      expiresAt,
      padThresholds: configurablePadThresholds,
    });
  });

  // Step 7: Validate Liveness Challenge & PAD Telemetry
  app.post('/api/liveness/verify', requireFirebaseAuth, rateLimit(20, 60_000), async (req: AuthRequest, res) => {
    if (req.rawToken) {
      await syncSecurityThresholdsFromFirestore(req.rawToken);
    }
    const uid = req.user!.uid;
    const {
      challengeId,
      challengeToken,
      studentId,
      sessionId,
      classroomId,
      stepResults,
      maxFacesDetected,
      averageQualityScore,
      temporalMotionScore,
      depthParallaxScore,
    } = req.body as {
      challengeId?: string;
      challengeToken?: string;
      studentId?: string;
      sessionId?: string;
      classroomId?: string;
      stepResults?: Array<{
        challenge: string;
        startedAt: number;
        completedAt: number;
        metrics?: {
          earMin?: number;
          earMax?: number;
          yawPeak?: number;
        };
      }>;
      maxFacesDetected?: number;
      averageQualityScore?: number;
      temporalMotionScore?: number;
      depthParallaxScore?: number;
    };

    if (!challengeId || !studentId || !sessionId || !classroomId || !Array.isArray(stepResults)) {
      res.status(400).json({ error: 'Incomplete liveness verification payload.' });
      return;
    }

    let challenge: ChallengeSession | undefined = activeChallenges.get(challengeId);
    if (!challenge && typeof challengeToken === 'string' && challengeToken.length > 0) {
      const decodedChallenge = verifySignedToken<{
        type: string;
        challengeId: string;
        uid: string;
        studentId: string;
        sessionId: string;
        classroomId: string;
        sequence: Array<'BLINK_EYES' | 'TURN_LEFT' | 'TURN_RIGHT' | 'LOOK_STRAIGHT'>;
        issuedAt: number;
        expiresAt: number;
      }>(challengeToken);
      if (
        decodedChallenge &&
        decodedChallenge.type === 'LIVENESS_CHALLENGE' &&
        decodedChallenge.challengeId === challengeId
      ) {
        challenge = {
          challengeId: decodedChallenge.challengeId,
          uid: decodedChallenge.uid,
          studentId: decodedChallenge.studentId,
          sessionId: decodedChallenge.sessionId,
          classroomId: decodedChallenge.classroomId,
          sequence: decodedChallenge.sequence,
          issuedAt: decodedChallenge.issuedAt,
          expiresAt: decodedChallenge.expiresAt,
          consumed: usedTokenNonces.has(challengeId),
        };
      }
    }

    if (!challenge) {
      res.status(403).json({ verified: false, error: 'Liveness challenge not found or expired.' });
      return;
    }
    if (challenge.consumed || usedTokenNonces.has(challengeId)) {
      res.status(403).json({ verified: false, error: 'Liveness challenge has already been used.' });
      return;
    }
    if (Date.now() > challenge.expiresAt) {
      activeChallenges.delete(challengeId);
      res.status(403).json({ verified: false, error: 'Liveness challenge expired. Please restart verification.' });
      return;
    }
    if (
      challenge.uid !== uid ||
      challenge.studentId !== studentId ||
      challenge.sessionId !== sessionId ||
      challenge.classroomId !== classroomId
    ) {
      res.status(403).json({ verified: false, error: 'Challenge binding mismatch.' });
      return;
    }

    // Consume immediately (single-use enforcement)
    challenge.consumed = true;
    usedTokenNonces.add(challengeId);

    if (typeof maxFacesDetected !== 'number' || maxFacesDetected !== 1) {
      res.status(403).json({
        verified: false,
        failedStage: 'MULTIPLE_OR_NO_FACE',
        error: maxFacesDetected && maxFacesDetected > 1
          ? 'Multiple faces detected in frame. Ensure only one person is visible.'
          : 'Face tracking lost during liveness challenge.',
      });
      return;
    }

    if (stepResults.length !== challenge.sequence.length) {
      res.status(403).json({
        verified: false,
        failedStage: 'INCOMPLETE_CHALLENGE',
        error: 'All randomized liveness challenges must be completed.',
      });
      return;
    }

    for (let i = 0; i < challenge.sequence.length; i++) {
      const expectedStep = challenge.sequence[i];
      const submitted = stepResults[i];
      if (!submitted || submitted.challenge !== expectedStep) {
        res.status(403).json({
          verified: false,
          failedStage: 'CHALLENGE_ORDER_MISMATCH',
          error: 'Liveness challenge sequence mismatch.',
        });
        return;
      }
      if (submitted.completedAt - submitted.startedAt < 180) {
        res.status(403).json({
          verified: false,
          failedStage: 'SYNTHETIC_TIMING',
          error: 'Unrealistically fast challenge transition detected.',
        });
        return;
      }
      if (expectedStep === 'BLINK_EYES') {
        const earMin = submitted.metrics?.earMin ?? 1;
        const earMax = submitted.metrics?.earMax ?? 0;
        if (earMin > 0.24 || earMax - earMin < 0.04) {
          res.status(403).json({
            verified: false,
            failedStage: 'BLINK_VALIDATION_FAILED',
            error: 'Complete eye blink cycle (open -> close -> open) was not validated.',
          });
          return;
        }
      }
      if (expectedStep === 'TURN_LEFT') {
        const yaw = submitted.metrics?.yawPeak ?? 0;
        if (yaw > -0.14) {
          res.status(403).json({
            verified: false,
            failedStage: 'HEAD_LEFT_FAILED',
            error: 'Insufficient leftward head rotation detected.',
          });
          return;
        }
      }
      if (expectedStep === 'TURN_RIGHT') {
        const yaw = submitted.metrics?.yawPeak ?? 0;
        if (yaw < 0.14) {
          res.status(403).json({
            verified: false,
            failedStage: 'HEAD_RIGHT_FAILED',
            error: 'Insufficient rightward head rotation detected.',
          });
          return;
        }
      }
    }

    if (
      typeof averageQualityScore !== 'number' ||
      averageQualityScore < configurablePadThresholds.minQualityScore
    ) {
      res.status(403).json({
        verified: false,
        failedStage: 'POOR_IMAGE_QUALITY',
        error: 'Camera image quality or lighting is too poor for verification.',
      });
      return;
    }

    if (
      typeof temporalMotionScore !== 'number' ||
      temporalMotionScore < configurablePadThresholds.minTemporalVariance ||
      typeof depthParallaxScore !== 'number' ||
      depthParallaxScore < configurablePadThresholds.minDepthParallax
    ) {
      res.status(403).json({
        verified: false,
        failedStage: 'PRESENTATION_ATTACK_SUSPECTED',
        error: 'Presentation attack heuristic failed: insufficient 3D parallax or natural facial micro-motion (possible static photo/screen replay).',
      });
      return;
    }

    const livenessNonce = crypto.randomUUID();
    const expiresAt = Date.now() + 120_000;
    const livenessToken = signVerificationToken({
      type: 'LIVENESS_VERIFIED',
      uid,
      studentId,
      sessionId,
      classroomId,
      challengeId,
      nonce: livenessNonce,
      expiresAt,
    });

    res.json({
      verified: true,
      livenessToken,
      challengeId,
      expiresAt,
    });
  });

  // Phase 2: Encrypt Biometric Template for Storage
  app.post('/api/face/encrypt-template', requireFirebaseAuth, rateLimit(20, 60_000), (req: AuthRequest, res) => {
    const { embedding, consentAccepted, sampleCount } = req.body as {
      embedding?: number[];
      consentAccepted?: boolean;
      sampleCount?: number;
    };

    if (consentAccepted !== true) {
      res.status(400).json({ error: 'Explicit biometric consent is required before enrollment.' });
      return;
    }
    if (!Array.isArray(embedding) || embedding.length < 64 || embedding.length > 1024) {
      res.status(400).json({ error: 'Valid normalized facial embedding vector is required.' });
      return;
    }
    if (typeof sampleCount !== 'number' || sampleCount < 3) {
      res.status(400).json({ error: 'At least 3 clear face angle samples are required.' });
      return;
    }
    const validNumbers = embedding.every((v) => typeof v === 'number' && Number.isFinite(v));
    if (!validNumbers) {
      res.status(400).json({ error: 'Embedding vector contains invalid numbers.' });
      return;
    }

    const encrypted = encryptEmbedding(embedding);
    res.json({
      ...encrypted,
      modelVersion: 'mediapipe-arcface-hybrid-v1.0',
    });
  });

  // Step 8 & 9: Perform 1:1 Face Verification + Issue Single-Use Attendance Receipt
  app.post('/api/face/verify', requireFirebaseAuth, rateLimit(15, 60_000), async (req: AuthRequest, res) => {
    if (req.rawToken) {
      await syncSecurityThresholdsFromFirestore(req.rawToken);
    }
    const uid = req.user!.uid;
    const {
      studentId,
      session,
      livenessToken,
      liveEmbedding,
      storedTemplate,
    } = req.body as {
      studentId?: string;
      session?: {
        id: string;
        classroomId: string;
        sessionDate: string;
        startTime: string;
        endTime: string;
        status: string;
      };
      livenessToken?: string;
      liveEmbedding?: number[];
      storedTemplate?: {
        encryptedEmbedding: string;
        iv: string;
        authTag: string;
        modelVersion: string;
      };
    };

    if (!studentId || !session || !livenessToken || !Array.isArray(liveEmbedding) || !storedTemplate) {
      res.status(400).json({ error: 'Missing required face verification data.' });
      return;
    }

    // Step 9: Recheck session expiry & attendance time window
    const windowCheck = validateSessionWindow(session);
    if (!windowCheck.permitted) {
      res.status(403).json({
        verified: false,
        failedStage: 'TIME_WINDOW_EXPIRED',
        error: windowCheck.message,
      });
      return;
    }

    const decodedLiveness = verifySignedToken<{
      type: string;
      uid: string;
      studentId: string;
      sessionId: string;
      classroomId: string;
      challengeId: string;
      nonce: string;
      expiresAt: number;
    }>(livenessToken);

    if (
      !decodedLiveness ||
      decodedLiveness.type !== 'LIVENESS_VERIFIED' ||
      decodedLiveness.uid !== uid ||
      decodedLiveness.studentId !== studentId ||
      decodedLiveness.sessionId !== session.id ||
      decodedLiveness.classroomId !== session.classroomId
    ) {
      res.status(403).json({
        verified: false,
        failedStage: 'LIVENESS_TOKEN_INVALID',
        error: 'Liveness verification token is invalid or expired.',
      });
      return;
    }

    if (usedTokenNonces.has(decodedLiveness.nonce)) {
      res.status(403).json({
        verified: false,
        failedStage: 'TOKEN_REUSE_BLOCKED',
        error: 'Verification token already consumed. Start a new verification.',
      });
      return;
    }
    usedTokenNonces.add(decodedLiveness.nonce);

    let registeredEmbedding: number[];
    try {
      registeredEmbedding = decryptEmbedding(
        storedTemplate.encryptedEmbedding,
        storedTemplate.iv,
        storedTemplate.authTag,
      );
    } catch {
      res.status(400).json({
        verified: false,
        failedStage: 'TEMPLATE_DECRYPT_ERROR',
        error: 'Biometric template could not be decrypted. Please re-enroll your face template.',
      });
      return;
    }

    const similarityScore = Number(cosineSimilarity(liveEmbedding, registeredEmbedding).toFixed(4));
    const verifiedAt = getKolkataTimeInfo().iso;

    if (similarityScore < configurableFaceThreshold) {
      res.status(403).json({
        verified: false,
        similarityScore,
        threshold: configurableFaceThreshold,
        modelVersion: storedTemplate.modelVersion,
        verifiedAt,
        failedStage: 'FACE_MISMATCH',
        error: `Face verification failed (similarity ${similarityScore.toFixed(2)} below threshold ${configurableFaceThreshold.toFixed(2)}).`,
      });
      return;
    }

    const receiptNonce = crypto.randomUUID();
    const verificationReceipt = signVerificationToken({
      type: 'ATTENDANCE_RECEIPT',
      uid,
      studentId,
      sessionId: session.id,
      classroomId: session.classroomId,
      challengeId: decodedLiveness.challengeId,
      similarityScore,
      nonce: receiptNonce,
      expiresAt: Date.now() + 60_000,
    });

    res.json({
      verified: true,
      similarityScore,
      threshold: configurableFaceThreshold,
      modelVersion: storedTemplate.modelVersion,
      verifiedAt,
      verificationReceipt,
    });
  });

  // Ensure unknown /api/* paths return structured JSON 404 instead of SPA HTML
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  if (IS_PROD) {
    const distPath = path.resolve(__dirname, 'dist');
    const publicMediapipePath = path.resolve(__dirname, 'public', 'mediapipe');
    const setStaticHeaders = (res: Response, filePath: string) => {
      if (filePath.endsWith('.wasm')) {
        res.setHeader('Content-Type', 'application/wasm');
      } else if (filePath.endsWith('.js') || filePath.endsWith('.mjs')) {
        res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      } else if (filePath.endsWith('.task')) {
        res.setHeader('Content-Type', 'application/octet-stream');
      }
    };
    app.use(express.static(distPath, { setHeaders: setStaticHeaders }));
    if (fs.existsSync(publicMediapipePath)) {
      app.use('/mediapipe', express.static(publicMediapipePath, { setHeaders: setStaticHeaders }));
    }
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`VeriCampus Smart Attendance server running on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
