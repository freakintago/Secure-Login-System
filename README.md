# Secure Login System

A beginner-friendly authentication web app built with Node.js, Express, SQLite and bcrypt.

## Features
- Register and sign in with a username and password
- Passwords are hashed with bcrypt (never stored as plain text)
- SQLite database with parameterized queries
- Server-side sessions stored in SQLite
- Login/register rate limiting and security headers
- Responsive purple cybersecurity-themed interface
- Authenticated account view and logout

## Run locally
1. Install Node.js 20 or newer.
2. Clone this repository and open the folder.
3. Run `npm install`.
4. Copy `.env.example` to `.env` and set a long random `SESSION_SECRET`.
5. Run `npm start`.
6. Open `http://localhost:3000`.

## Deploy on Render
Create a Web Service connected to this repository. Use:
- Build command: `npm install`
- Start command: `npm start`
- Add `NODE_ENV=production`
- Add a secret `SESSION_SECRET`
- Attach a persistent disk mounted at `/opt/render/project/src/data`; set `DATA_DIR=/opt/render/project/src/data`.

Without persistent storage, SQLite data can be lost when the service restarts or redeploys.

## Security notes
Educational starter project, not a production identity provider. Use HTTPS, keep dependencies updated, protect environment secrets, and test with sample accounts only. Never commit passwords, `.env`, or database files.

## Structure
- `server.js` — server and authentication routes
- `public/` — frontend interface
- `data/` — runtime SQLite databases (ignored by Git)
