# BlueHour — Bluesky auto-poster

Auto-posts one image + AI caption + your Blogger link to Bluesky, every day.
Images come from the `images/` folder in this repo. No upload button anywhere.

## Deploy in one click

[![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/new?template=https://github.com/guravnarendra/blue)

1. Click **Deploy on Railway** above (or deploy this repo as a Railway service).
2. In Railway → Variables, set these 7 only:

| Variable | Example |
|---|---|
| `ADMIN_PASSWORD` | a long random secret, 12+ characters (dashboard login, username is `admin`) |
| `BLUESKY_USERNAME` | `you.bsky.social` |
| `BLUESKY_APP_PASSWORD` | `xxxx-xxxx-xxxx-xxxx` (App Password from Bluesky settings, not your main password) |
| `LLM_API_KEY` | your external LLM API key |
| `LLM_BASE_URL` | `https://api.openai.com/v1` |
| `LLM_MODEL` | `gpt-4.1-mini` (must be a vision-capable model) |
| `BLOGGER_LINK` | `https://yourblog.blogspot.com/2026/12/my-article.html` (same link on every post) |

3. Open the Railway domain, sign in as `admin` with `ADMIN_PASSWORD`.
4. Press **Start**. Start tests the LLM and Bluesky login first — if either fails it tells you which one, and nothing is posted. Press **Stop** any time to pause; scheduled posts are cancelled and no new ones are queued.

Optional, for history to survive redeploys: attach a Railway persistent volume mounted at `/data`. Without a volume the app still runs — the database is recreated and images are re-imported from `images/` on the next deploy.

## Add images

1. Copy JPG / PNG / WebP files into `images/`.
2. Commit and push to GitHub.
3. Railway redeploys and imports the new images automatically.

Disable an image in Image Library to stop using it. There is no upload in the dashboard.

## Schedule

Default: 1 post a day at 10:00 Asia/Kolkata, cycling through enabled images (5 most recent skipped). Change the time / timezone / reuse in Automation in the dashboard — no env var needed for that.

## Local run

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# edit .env, then:
python app.py
```

Open `http://127.0.0.1:8000`, sign in as `admin`.
