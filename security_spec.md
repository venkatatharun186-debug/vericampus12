# VeriCampus Smart Attendance Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **Unique Attendance Per Student & Session**: Attendance records MUST use deterministic ID `{sessionId}_{studentId}` and may only be created by the authenticated student (`uid == request.auth.uid`) with a valid server-issued `verificationReceipt` or by an authorized faculty/admin.
2. **PII Isolation**: Student email, phone, and password hash live strictly in `students/{studentId}/private/contact`; readable only by the student owner or admin.
3. **Biometric Protection**: `face_embeddings/{studentId}` stores only AES-256-GCM encrypted ciphertext (`encryptedEmbedding`, `iv`, `authTag`) and is readable/writable strictly by the student owner or admin.
4. **Role Integrity**: Only bootstrapped admin (`harikam500@gmail.com` with `email_verified == true`) or existing admins in `/admins/{uid}` can create/modify `/admins`, `/departments`, `/classes`, `/classrooms`, `/faculty`, `/subjects`, `/timetable`. Students cannot self-escalate roles.
5. **Immutable Audit Trail**: `audit_logs` and `verification_logs` cannot be updated or deleted once created.
6. **Temporal Integrity**: All `createdAt` / `updatedAt` timestamps on Firestore writes are validated against `request.time`.

## 2. The "Dirty Dozen" Attack Payloads (All Must Fail with PERMISSION_DENIED)
1. **Unauthenticated Read**: `GET /students/stu_1` with `auth = null`.
2. **Unverified Email Write**: `CREATE /students/stu_1` with `auth.token.email_verified = false`.
3. **Admin Escalation**: Student creates `/admins/{theirUid}` to promote themselves.
4. **Shadow Field Injection**: Student creates `/attendance_records/s1_stu1` with extra ghost field `bypassAdminCheck: true`.
5. **Identity Spoofing**: Student A (`uid_a`) creates `/face_embeddings/stu_b` with `uid: "uid_b"`.
6. **Cross-Student PII Read**: Student A reads `/students/stu_b/private/contact`.
7. **Biometric Tampering**: Student A reads or deletes `/face_embeddings/stu_b`.
8. **ID Poisoning**: Client writes `/attendance_records/` with a 500-char invalid ID containing `/$`.
9. **Client-Forged Timestamp**: Client creates `/verification_logs/log1` with `createdAt` set to yesterday instead of `request.time`.
10. **Duplicate / Overwrite Attendance**: Student updates an already marked `/attendance_records/s1_stu1` to change status.
11. **Audit Log Tampering**: Faculty or Student tries to `update` or `delete` `/audit_logs/log1`.
12. **Blanket List Scrape**: Unrelated student tries to `list` `/verification_logs` belonging to another student.
