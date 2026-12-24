# APIShield

<p align="center">
  <a href="https://apishield-web.onrender.com"><strong>Open Live APIShield Dashboard</strong></a>
  ·
  <a href="https://apishield-api-9fl6.onrender.com/api/v1/health">API Health</a>
</p>

**Live application:** https://apishield-web.onrender.com  
**Backend API:** https://apishield-api-9fl6.onrender.com

APIShield is a Java-based API security assessment platform for **authorised testing only**.

## Features
- Register HTTPS API targets with hostname validation.
- Reject localhost, IP-literal, private, link-local and reserved targets before assessment.
- Run a non-invasive HTTP HEAD assessment with bounded timeouts and redirects disabled.
- Record HTTP status, response time and evidence-backed response-header observations.
- Persist targets, scan history and findings in PostgreSQL.
- React + TypeScript dashboard; Spring Boot 3 / Java 21 REST API.

## Current assessment coverage
APIShield currently checks whether common response headers are observed: HSTS, X-Content-Type-Options, Content-Security-Policy, Referrer-Policy and X-Frame-Options. Missing headers are **low-severity observations**, not proof of exploitability. HEAD-only checks may not reflect all application routes or authenticated contexts. Rate limiting, authentication, CORS behavior, input validation and active testing are not yet assessed.

## Run locally
Create a PostgreSQL database named `apishield`, then:
```bash
cd backend
mvn spring-boot:run
```
Defaults are localhost:5432, user/password apishield. Override with JDBC_DATABASE_URL, DB_USER and DB_PASSWORD. Health: `/api/v1/health`.

Frontend:
```bash
cd frontend
npm install
npm run dev
```
Set `VITE_API_BASE_URL` to the backend base URL.

## API
- `GET /api/v1/health`
- `GET /api/v1/targets`
- `POST /api/v1/targets` with `{ "name": "My API", "url": "https://api.example.com" }`
- `GET /api/v1/scans`
- `POST /api/v1/targets/{id}/scans`
- `GET /api/v1/scans/{id}/findings`

## Safety boundaries
Only register and assess APIs you own or have explicit permission to test. The scanner sends a single HEAD request, does not follow redirects, accepts HTTPS on port 443 only, and blocks localhost and IP-literal targets plus DNS results classified as local/private/reserved. DNS rebinding and unusual network topologies require additional infrastructure-level egress controls before treating this as a production scanner. Never use this tool against systems without written authorisation.
