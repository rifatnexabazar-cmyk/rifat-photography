# Rifat Photography — Render Deployment

## Features
- Public photography portfolio and package website
- Booking form saves every request in PostgreSQL
- After successful save, opens WhatsApp with booking details to +8801985430604
- Admin panel at `/admin` with login, booking list and status updates

## Render setup
1. Create a PostgreSQL database in Render.
2. Create a Web Service from this GitHub repository.
3. Build command: `npm install`
4. Start command: `npm start`
5. Add environment variables:
   - `NODE_ENV` = `production`
   - `DATABASE_URL` = Render PostgreSQL Internal Database URL
   - `ADMIN_EMAIL` = your chosen admin email
   - `ADMIN_PASSWORD` = a strong unique password
   - `JWT_SECRET` = a long random secret (at least 32 random characters)
6. Deploy. Open `/admin` to log in.

Do not share ADMIN_PASSWORD or JWT_SECRET. Do not commit `.env`.
