# CUJO-like IoT Security Platform

A from-scratch Spring Boot skeleton for an IoT cybersecurity platform with:

- device fingerprinting
- fingerprint rules
- device profile / learned behavior profile
- URL reputation
- device reputation
- policy decisions
- dry-run enforcement
- AWS-native storage using S3 + DynamoDB
- LocalStack for local development

## Stack

- Java 21
- Spring Boot 4
- AWS SDK v2
- DynamoDB Enhanced Client
- S3
- LocalStack

## Features in this skeleton

- `POST /api/v1/observations` to ingest an observation
- fingerprint rules for:
  - IP camera
  - printer
  - smart TV
  - router
- stores raw observation JSON in S3
- stores learned behavior profile JSON in S3
- stores current device profile in DynamoDB
- stores current device reputation in DynamoDB
- stores policy decision history in DynamoDB
- caches URL reputation in DynamoDB
- returns a single processing response with fingerprint, URL verdicts, reputation, and decision

## Local run

Start LocalStack:

```bash
docker compose up -d
```

Run the app:

```bash
./mvnw spring-boot:run
```

Or:

```bash
mvn spring-boot:run
```

## Sample test call

```bash
curl -X POST http://localhost:8080/api/v1/observations   -H 'Content-Type: application/json'   --data @samples/observations/camera.json
```

Get device profile:

```bash
curl http://localhost:8080/api/v1/devices/home-001/AA:BB:CC:DD:EE:FF
```

Get device reputation:

```bash
curl http://localhost:8080/api/v1/devices/home-001/AA:BB:CC:DD:EE:FF/reputation
```

List recent decisions:

```bash
curl "http://localhost:8080/api/v1/devices/home-001/AA:BB:CC:DD:EE:FF/decisions?limit=10"
```

Test URL reputation directly:

```bash
curl -X POST http://localhost:8080/api/v1/url-reputation/check   -H 'Content-Type: application/json'   -d '{"url":"https://evil-login-security-check.example"}'
```

List fingerprint rules:

```bash
curl http://localhost:8080/api/v1/fingerprint-rules
```

Test fingerprint rules:

```bash
curl -X POST http://localhost:8080/api/v1/fingerprint-rules/test   -H 'Content-Type: application/json'   --data @samples/observations/camera.json
```

## Notes

- This is a **code skeleton**, not a production threat intel system.
- The default URL reputation provider is a **local heuristic provider** so the project runs offline.
- You can later swap `HeuristicUrlReputationProvider` for a commercial provider adapter.
- The app bootstraps the S3 bucket and DynamoDB tables on startup for local development.

## DynamoDB tables

The skeleton uses separate tables for simplicity:

- `iot-device-profiles`
- `iot-device-reputations`
- `iot-policy-decisions`
- `iot-url-reputations`

## S3 bucket

- `iot-security-artifacts`

Objects are stored under:
- `raw/site=<siteId>/date=<yyyy-MM-dd>/...`
- `profiles/learned/site=<siteId>/device=<mac>/...`

