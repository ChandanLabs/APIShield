# APIShield

APIShield is an API security assessment platform for authorised testing only.

## Milestone 1 — Foundation
- React + TypeScript dashboard (demo data is labelled).
- Spring Boot 3 / Java 21 backend.
- Health endpoint: GET /api/v1/health.
- No live vulnerability scanning is implemented yet.

## Run locally
Backend (JDK 21 and Maven):
```bash
cd backend && mvn spring-boot:run
```
Health: http://localhost:8080/api/v1/health

Frontend (Node.js 20+):
```bash
cd frontend && npm install && npm run dev
```

## Safety
Only assess APIs you own or are explicitly authorised to test. Before live scanning, implement explicit target registration, strict URL/DNS validation, private/link-local/metadata address blocking, bounded request rates, timeouts and auditable scope.
