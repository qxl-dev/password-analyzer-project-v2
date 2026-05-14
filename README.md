# Password Analyzer Project

## Backend stack
- Python + Flask API
- Password strength scoring + entropy
- HaveIBeenPwned range-query breach check

## Quick start

```bash
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

## Tests

```bash
pytest -q
```

## Security and resilience features included
- Input type and length validation (`MAX_PASSWORD_LENGTH`)
- Request body size limit (`MAX_CONTENT_LENGTH_BYTES`)
- API rate limiting (`flask-limiter`)
- Breach API timeout/failure handling
- Structured rotating logs in `logs/app.log`

## Frontend
- Current runtime UI: Flask template + React script in `static/app.js`
- Production React toolchain: see `frontend/` (Vite + Vitest)

## Production
See [docs/deployment.md](docs/deployment.md) for Gunicorn + reverse proxy setup.
