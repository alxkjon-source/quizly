# Quizly — live bilingual quiz (English + മലയാളം)

© 2026 Asquare Studio · Creator: Alex K John

Quizly runs completely on **Netlify**:

| Part | Where | File |
|---|---|---|
| Frontend (the app people see) | Netlify static hosting | `public/index.html` |
| Backend (API, marking, logins) | Netlify Functions | `netlify/functions/api.mjs` |
| Database | Netlify Blobs (built in, no setup) | — |

Live screens refresh every 2 seconds, which comfortably handles 100 participants.

## Folder structure

```
quizly/
├── netlify.toml                  Netlify settings and security headers
├── package.json                  one dependency: @netlify/blobs
├── public/index.html             frontend (HTML + CSS + JavaScript, 165 built-in questions)
└── netlify/functions/api.mjs     backend API
```

## Deploy (about 10 minutes)

### Option A — with GitHub (recommended)
1. Create a new GitHub repository and upload everything in this folder.
2. In Netlify: **Add new site → Import an existing project → GitHub**, then pick the repository.
   Netlify reads `netlify.toml` itself, so leave the build command empty.
3. In Netlify: **Site configuration → Environment variables → Add a variable**
   - Key: `SETUP_CODE`
   - Value: a secret code only you know, for example `Quizly-Setup-7391`
4. Click **Deploys → Trigger deploy** so the variable takes effect.

### Option B — with the Netlify CLI
```bash
npm install -g netlify-cli
cd quizly
npm install
netlify login
netlify init                      # create or link the site
netlify env:set SETUP_CODE "Quizly-Setup-7391"
netlify deploy --prod
```

> Dragging the folder onto Netlify Drop does **not** work: the backend function needs its dependency installed by a proper deploy.

## First-time setup
1. Open your site and click **★ Login** (top right).
2. Enter the **SETUP_CODE**, then choose the superadmin ID and password (at least 6 characters).
   This can only be done once. After that, the setup code stops working.
3. As superadmin, open **👥 Quiz masters** and add your quiz masters.

## Running a quiz
1. A quiz master signs in and fills in **Quiz details** (name, venue, date and time).
2. Choose the topic, Bible books, chapter portion, lessons, level, age group, number of questions and seconds per question.
3. Press **Start live quiz**, or **⏰ Schedule auto-start** to start at a set time with a countdown.
4. Participants open the site, type their name and press **Join quiz**.
5. When finished, press **End quiz**, check the leaderboard, then press **✅ Approve & publish results**.

## Security
- The answer key stays on the server. Participants receive one question at a time, without the answer.
- The server marks every answer, returns 👍 or 👎 at once, and locks it, so answers can't be changed afterwards.
- Answering time is measured by the server, so it can't be faked.
- Passwords are stored with scrypt and compared in constant time. Logins lock after 5 wrong attempts.
- Sessions are random tokens and expire after 7 days. Removing a quiz master signs them out immediately.
- The superadmin can only be created with the secret `SETUP_CODE`.
- Security headers (CSP, X-Frame-Options and others) are set in `netlify.toml`.

## Local development
```bash
npm install
netlify dev          # opens http://localhost:8888 with functions and blobs
```
Set `SETUP_CODE` in a `.env` file or with `netlify env:set` before testing setup.

## API (POST /api, JSON body `{ "action": ... }`)
| Who | Actions |
|---|---|
| Anyone | `state`, `join`, `next`, `answer`, `review` |
| Sign-in | `setup`, `login`, `me`, `logout` |
| Quiz master | `bank.list`, `bank.save`, `bank.import`, `bank.delete`, `quiz.start`, `quiz.announce`, `quiz.startNow`, `quiz.cancel`, `quiz.resched`, `quiz.end`, `quiz.publish`, `quiz.unpublish`, `board` |
| Superadmin | `masters.list`, `masters.add`, `masters.remove`, `masters.reset`, `cred.change` |
