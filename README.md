# Secure Login System

A beginner-friendly secure authentication web application built with Node.js, Express, SQLite, and bcrypt.

## Features
- User registration and login
- Password hashing with bcrypt (never stores plain-text passwords)
- SQLite database with parameterized SQL queries
- Server-side sessions stored in SQLite
- Login rate limiting and security headers
- Responsive login/register interface
- Logout and authenticated account page

## Run locally
1. Install Node.js 20 or newer.
2. Clone this repository and open its folder.
3. Run `npm install`.
4. Copy `.env.example` to `.env` and set a long random `SESSION_SECRET`.
5. Run `npm start`.
6. Open `http://localhost:3000`.

## Deploy on Render
Create a **Web Service** connected to this repository:
- Runtime: Node
- Build command: `npm install`
- Start command: `npm start`

Add environment variables:
- `NODE_ENV=production`
- `SESSION_SECRET`: a long, random secret (do not publish it)

Attach a persistent disk mounted at `/opt/render/project/src/data` and set `DATA_DIR=/opt/render/project/src/data` so the SQLite user and session databases survive deploys. Without persistent storage, local SQLite data may be lost on redeploy.

## Security notes
This is an educational starter project, not a substitute for a professional identity system or a production security review. Use HTTPS in deployment, keep dependencies updated, use a unique secret, and never commit `.env`, database files, or real credentials. Test with sample accounts and passwords only.

## Project structure
- `server.js` — Express server and authentication routes
- `public/` — frontend files
- `data/` — runtime SQLite databases (ignored by Git)
- `.env.example` — environment variable template
