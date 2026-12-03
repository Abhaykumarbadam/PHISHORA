# Deploying Phishora AI

The repository already contains everything a host needs: `Dockerfile`, `render.yaml`, `Procfile`
and `requirements-deploy.txt`. Public mode (`PHISHORA_PUBLIC=1`, set automatically by the Dockerfile)
adds three protections that matter once strangers can use the site:

* every visitor sees only their own history (scan ids are kept in a signed cookie);
* each IP address may run `PHISHORA_RATE_LIMIT` checks per minute (default 20);
* the test-lab switch `PHISHORA_ALLOW_PRIVATE` is refused, so the SSRF protection cannot be turned off;
* the session cookie is HTTP-only and Secure, and security headers (CSP, frame protection) are sent.

Each gunicorn worker keeps its own rate-limit counters, so with two workers the effective limit is up to
twice the configured value.

`PHISHORA_SECRET_KEY` is required in public mode (the app refuses to start without it): every server
process must sign visitor cookies with the same key. If the host puts more than one proxy in front of the
app and all visitors appear to share one rate limit, set `PHISHORA_PROXY_HOPS` to the number of proxies.
Free plans usually put an idle app to sleep, so the first request after a pause can take a while,
and the SQLite history is lost when the container is rebuilt.

## Option A - Hugging Face Spaces (free, no credit card)

1. Create an account at huggingface.co and click **New Space**.
2. Name it (e.g. `phishora-ai`), choose **Docker** as the SDK and **Blank** template, visibility Public.
3. Upload these files and folders from the project (drag-and-drop in the *Files* tab works):
   `Dockerfile`, `requirements.txt`, `requirements-deploy.txt`, `phishora/`, `webapp/`, and from
   `models/` the five files `url_model.json`, `url_model_meta.json`, `page_model.json`, `page_model_xgb.json`, `risk_config.json`.
4. Replace the Space's `README.md` with `deploy/huggingface/README.md` (its header tells Spaces to use port 7860).
5. In **Settings > Variables and secrets** add a secret `PHISHORA_SECRET_KEY` with a long random value and a
   variable `PHISHORA_FRAME_ANCESTORS` = `https://huggingface.co` (Spaces shows the app inside a frame on huggingface.co).
6. The Space builds automatically (2-4 minutes). Your public link is `https://huggingface.co/spaces/<user>/phishora-ai`.

## Option B - Render (free web service)

1. Push the `phishora_ai` folder to a GitHub repository.
2. In the Render dashboard choose **New > Blueprint** and select the repository. Render reads `render.yaml`,
   builds the Dockerfile and generates `PHISHORA_SECRET_KEY` for you.
3. When the deploy finishes, open the `https://phishora-ai-xxxx.onrender.com` address it shows.

## Option C - any Linux server or VPS

```bash
pip install -r requirements-deploy.txt
export PHISHORA_PUBLIC=1 PHISHORA_SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))")
gunicorn --chdir webapp app:app --bind 0.0.0.0:8000 --workers 2 --threads 4 --timeout 30
```

Put a reverse proxy with HTTPS (Caddy or nginx + Let's Encrypt) in front of port 8000.

## Checking a deployment

* `GET /health` returns `{"status": "ok"}`.
* `POST /api/analyze` with `{"url": "http://paypal.com.account-verify.secure-login.tk/webscr", "deep": "never"}`
  should return `"verdict": "Phishing"`.

## Browser-only demo

`browser_demo/` contains a static page that runs Stage 1 (the URL model and its TreeSHAP explanation)
entirely in JavaScript. It can be hosted on any static host, for example GitHub Pages: copy the four
files in that folder to a repository, enable Pages, and open `index.html`. The full system with page
inspection needs one of the server options above.
