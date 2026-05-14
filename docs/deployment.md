# Production Deployment

## 1) Install dependencies

```bash
pip install -r requirements.txt
```

## 2) Set environment variables

Copy `.env.example` and set values for your environment.

## 3) Run with Gunicorn

```bash
gunicorn -w 2 -b 0.0.0.0:8000 wsgi:app
```

## 4) Reverse proxy (Nginx example)

```nginx
server {
    listen 80;
    server_name your-domain.com;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

## 5) Recommended hardening

- Keep `FLASK_DEBUG=0` in production.
- Run behind HTTPS.
- Monitor `logs/app.log` and rotate logs.
- Tune rate limits based on traffic patterns.
