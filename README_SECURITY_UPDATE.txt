FINSHIELD INDIA v3.0 — FIREBASE SERVER-SIDE API SECURITY UPDATE

WHAT CHANGED
- app.py now verifies Firebase ID tokens independently on every /api/* request.
- All existing API route paths, request/response shapes, financial calculations, and SQLite schema are preserved.
- The frontend sends Authorization: Bearer <Firebase ID token> for API calls.
- CSV export downloads also send the token.
- The public sign-in page and static frontend assets remain accessible without a token.
- Missing/invalid/expired tokens are rejected (401). If Firebase Admin server credentials are missing or invalid, API access fails closed (503).

FILES
- app.py: replace your current project app.py with this updated backend.
- templates/index.html: replace your current frontend template with this updated file.
- static/: copy/merge all files from this package's static folder.
- requirements.txt includes Firebase Admin so standard Railway and other host builds install the API authentication dependency.

FIREBASE SERVER CREDENTIALS (KEEP SECRET)
1. In Firebase Console -> Project settings -> Service accounts, generate a private key for Firebase Admin SDK.
2. NEVER put the service-account JSON in your website's static folder, frontend JavaScript, Git repository, or this ZIP.
3. For local Windows PowerShell testing, set an environment variable to the downloaded JSON file path:
   $env:GOOGLE_APPLICATION_CREDENTIALS="C:\secure\finshield-firebase-adminsdk.json"
4. Then start Flask in the same PowerShell window:
   python app.py
5. On Railway, open the FinShield service's Variables and add FIREBASE_SERVICE_ACCOUNT_JSON with the complete service-account JSON as its value. This is a server-side secret; never add it to source control or browser files. Redeploy after adding it.
   For hosts that mount a secret file instead, set GOOGLE_APPLICATION_CREDENTIALS to that file's path.
6. Firebase Authentication -> Settings -> Authorized domains must include localhost and your HTTPS deployment domain.

IMPORTANT
- The Firebase Web App config in static/firebase-config.js is public client configuration; the Admin service-account key is private server credential. They are different.
- Every /api/* endpoint, including health and CSV export, now requires a valid Firebase ID token.
- This is authentication. If you later want user A to be unable to see user B's database records, the database must also be partitioned by Firebase UID and queries must enforce ownership. This update does not add per-user data isolation; existing SQLite data remains shared among authenticated users.
- Use HTTPS in production. Do not run the Flask development server as a public production server.
- The frontend's initial API data loading now waits until Firebase reports an authenticated user.

TEST
1. Without signing in, open /api/health in a private browser window: expect HTTP 401 JSON.
2. Sign in to FinShield; the dashboard should load normally. If it shows OFFLINE, confirm the deployment installed requirements.txt and has FIREBASE_SERVICE_ACCOUNT_JSON configured as a server secret.
3. Sign out; API requests made without a token should be rejected.
4. Do not publish or share the service-account JSON file.
