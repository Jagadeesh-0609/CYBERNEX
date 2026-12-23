# CYBERNEX

Explainable Security Operations Platform.

CYBERNEX is a standalone SOC and Blue Team security
platform under active development.

## Objectives

- Live security event collection
- Centralized log management
- Threat detection and correlation
- Incident investigation
- Security analytics and reporting

## Technology Stack

- FastAPI
- Python
- MySQL
- SQLAlchemy
- React and TypeScript (planned)

## Current Implementation

- Backend API foundation
- MySQL database connectivity
- API liveness and readiness checks
- Automated API health tests
- Encrypted local development credentials

## Development Startup

From the backend directory:

    powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\start-dev.ps1

## Testing

    .\.venv\Scripts\python.exe -m pytest tests -v

## API Documentation

http://127.0.0.1:8000/docs

## Project Status

Under active development.