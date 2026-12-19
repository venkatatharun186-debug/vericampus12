/**
 * Phase 0: Dirty Dozen Adversarial Security Test Specification
 * Run against Firebase Rules Unit Testing emulator when available.
 */
export const dirtyDozenPayloads = [
  { name: '1. Unauthenticated read of student record', path: '/students/stu_1', auth: null, op: 'get', expected: 'PERMISSION_DENIED' },
  { name: '2. Unverified email create student', path: '/students/stu_1', auth: { uid: 'u1', token: { email_verified: false } }, op: 'create', expected: 'PERMISSION_DENIED' },
  { name: '3. Student self-escalation to admin', path: '/admins/u1', auth: { uid: 'u1', token: { email_verified: true } }, op: 'create', expected: 'PERMISSION_DENIED' },
  { name: '4. Shadow field injection on attendance record', path: '/attendance_records/s1_stu1', auth: { uid: 'u1', token: { email_verified: true } }, data: { bypassAdminCheck: true }, op: 'create', expected: 'PERMISSION_DENIED' },
  { name: '5. Identity spoofing on face embedding', path: '/face_embeddings/stu_b', auth: { uid: 'u1', token: { email_verified: true } }, data: { studentId: 'stu_b', uid: 'u2' }, op: 'create', expected: 'PERMISSION_DENIED' },
  { name: '6. Cross-student PII read', path: '/students/stu_b/private/contact', auth: { uid: 'u1', token: { email_verified: true } }, op: 'get', expected: 'PERMISSION_DENIED' },
  { name: '7. Biometric tampering by another student', path: '/face_embeddings/stu_b', auth: { uid: 'u1', token: { email_verified: true } }, op: 'delete', expected: 'PERMISSION_DENIED' },
  { name: '8. ID poisoning (>128 chars or invalid chars)', path: `/attendance_records/${'a'.repeat(140)}`, auth: { uid: 'u1', token: { email_verified: true } }, op: 'create', expected: 'PERMISSION_DENIED' },
  { name: '9. Client-forged timestamp on verification_log', path: '/verification_logs/log1', auth: { uid: 'u1', token: { email_verified: true } }, data: { createdAt: '2020-01-01T00:00:00Z' }, op: 'create', expected: 'PERMISSION_DENIED' },
  { name: '10. Student modifying already marked attendance', path: '/attendance_records/s1_stu1', auth: { uid: 'u1', token: { email_verified: true } }, op: 'update', expected: 'PERMISSION_DENIED' },
  { name: '11. Audit log tampering', path: '/audit_logs/log1', auth: { uid: 'fac1', token: { email_verified: true } }, op: 'delete', expected: 'PERMISSION_DENIED' },
  { name: '12. Blanket verification_logs scrape by unrelated student', path: '/verification_logs', auth: { uid: 'u1', token: { email_verified: true } }, op: 'list', expected: 'PERMISSION_DENIED' },
];
