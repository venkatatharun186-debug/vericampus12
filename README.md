# VeriCampus — Smart Attendance Monitoring System

AI-powered college attendance platform combining server-enforced `Asia/Kolkata` attendance time windows, Classroom Bluetooth Low Energy (BLE) beacon verification, active MediaPipe facial liveness detection with presentation attack heuristics, and 1:1 encrypted biometric face verification.

## Architecture Overview

- **Frontend**: React 19, TypeScript, Vite, Tailwind CSS, Lucide Icons, MediaPipe Face Landmarker (`@mediapipe/tasks-vision`).
- **Backend (`server.ts`)**: Express + TypeScript server providing:
  - Firebase ID Token verification (`firebase-admin/auth`)
  - Authoritative `Asia/Kolkata` server clock and session window validation
  - Single-use HMAC-SHA256 verification tokens bound to `(uid, studentId, sessionId, classroomId, challengeId, expiresAt)`
  - Randomized server-issued liveness challenge sequences (`BLINK_EYES`, `TURN_LEFT`, `TURN_RIGHT`, `LOOK_STRAIGHT`) with 90s expiry
  - AES-256-GCM biometric template encryption and 1:1 cosine similarity matching
  - `scrypt` password hashing & verification for student USN credentials
  - Sliding-window rate limiting
- **Database & Security**: Cloud Firestore with hardened rules (`firestore.rules`), PII isolation (`/students/{id}/private/contact`), deterministic `{sessionId}_{studentId}` attendance records to prevent duplicates, and immutable `audit_logs` / `verification_logs`.
- **Mobile (Capacitor Android)**: `capacitor.config.ts`, `android/app/src/main/AndroidManifest.xml`, and `@capacitor-community/bluetooth-le` native scanner in `src/services/bleService.ts`.

## Local Execution

```bash
npm install
npm run dev
```

The server starts on `http://0.0.0.0:3000`.

## Security & Biometric Limitations

- Software-based active liveness (EAR blink cycle, 3D yaw tracking, temporal micro-motion variance, and 3D nose-to-ear depth parallax) detects static printed photos and basic screen replays, but cannot claim guaranteed defense against sophisticated hardware-injected deepfake feeds.
- Static BLE iBeacon UUID/Major/Minor + RSSI provides classroom proximity hints and is susceptible to wall bleed-through or beacon cloning unless paired with rotating cryptographic beacon payloads.
- When running in a desktop browser without physical BLE beacons, use the explicitly labelled **Development / Testing Mode — BLE Beacon Simulator**, which tags records as `SIMULATED_PASSED` in `verification_logs`.

## Building Android APK (Capacitor)

```bash
npm run build
npx cap add android
npx cap sync android
npx cap open android
```

## Implemented & Verified Features

- Student registration (unique USN, department, class/section, scrypt-hashed password)
- Explicit biometric consent + 3-angle camera enrollment + AES-256-GCM encrypted storage + revocation/deletion
- Randomized 4-step active liveness detection with voice prompts, oval guide, lighting/sharpness checks, multi-face rejection, and server expiry
- 1:1 server-side cosine similarity face verification with configurable similarity and PAD thresholds
- Classroom BLE beacon verification (native Capacitor Android scanner + RSSI EMA filter + labelled dev simulator)
- Faculty session creation, live attendance monitor, failed attempt diagnostics, manual override with mandatory audit reason, and CSV export
- Admin console for departments, classes, BLE classrooms, faculty, students, subjects, timetable, biometric governance, verification logs, and audit logs
