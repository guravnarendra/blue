# BlueHour — Bluesky image autoposter

A self-hosted dashboard and background scheduler for daily, image-attached Bluesky posts. It stores images, settings, post history, and the encryption key in a persistent data directory; drafts an image-aware caption through an OpenAI-compatible vision API; optionally appends a Blogger URL; and publishes through Bluesky's AT Protocol.

## Included

- Responsive dark dashboard, image gallery, ZIP upload, preview, post history, and activity/system views.
- SQLite queue and scheduler with timezone-aware daily times, retries, job leases, stable post record keys, and duplicate protection.
- Server-side image understanding through a configurable OpenAI-compatible API endpoint; captions are constrained for Bluesky and can include Blogger links.
- Bluesky app-password authentication (not the account's main password).
- Password login, CSRF protection, secure cookies on Railway, encrypted AI and Bluesky credentials, and no credentials in browser code.
- Railway Dockerfile, `railway.json`, persistent-volume guard, and single-worker WSGI startup.

## Local run

Requires Python 3.13+ and outbound HTTPS access to your AI endpoint and Bluesky.

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env and set a unique ADMIN_PASSWORD before the first run.
set -a; . ./.env; set +a
python app.py
```

Open `http://127.0.0.1:8000`. The initial admin credentials are read only when the data directory is first initialized. Change the password from Settings after signing in. `COOKIE_SECURE=0` is for local HTTP only; never use that value behind a public non-HTTPS endpoint.

Run included checks with `python -m unittest discover -s tests -v`.

## Railway deployment

The repo is configured to build with the included `Dockerfile` and run one Gunicorn worker. One worker is important because the scheduler runs alongside the web app and the application uses SQLite.

1. Push this folder to a GitHub repository and deploy that repository as a Railway service (or publish it as a Railway template to create a deploy button).
2. Attach a Railway persistent volume mounted at **`/data`**. The app intentionally refuses Railway startup without persistent storage; Railway's `RAILWAY_VOLUME_MOUNT_PATH` is used when available.
3. Set `ADMIN_USERNAME` and a strong `ADMIN_PASSWORD` as Railway service variables before first boot. Change `IMAGE_STORAGE_LIMIT_BYTES` if desired.
4. Deploy, open the assigned HTTPS domain, sign in, then configure Bluesky handle/app password, AI provider/base URL/model/API key, Blogger link, image library, timezone, and schedule. Enable automation only after connection checks pass.
5. Keep one service replica with the volume attached. Back up the database **and** `bluehour.key` together; the key is required to decrypt stored credentials.

`railway.json` and the Dockerfile are ready, but this archive contains no live Railway template ID or public repository URL. Railway does not provision a persistent volume from this repo config alone, and the app correctly will not run on Railway without one. A working public one-click badge/template must be created after the project is pushed to a repository and the volume is provisioned; no fake deploy button is included.

## Environment

- `ADMIN_USERNAME`, `ADMIN_PASSWORD`: initial admin identity; set before first launch.
- `DATA_DIR`: local data path; Docker defaults it to `/data`.
- `RAILWAY_VOLUME_MOUNT_PATH`: supplied by Railway when a volume is attached.
- `COOKIE_SECURE`: set `1` when serving HTTPS outside Railway; Railway deployments auto-enable secure cookies.
- `IMAGE_STORAGE_LIMIT_BYTES`: total original-plus-thumbnail image storage budget (default 1 GiB).
- `HOST`, `PORT`: development server bind address; production uses Gunicorn and Railway's `PORT`.

## Operational notes

- The AI integration expects a reachable OpenAI-compatible **vision** endpoint/model; a text-only model cannot interpret images. Credentials are encrypted at rest with the installation key.
- Bluesky requires an app password generated from account settings. Do not enter the main account password.
- Tests are local and no real external account credentials are included. Run connection checks from the dashboard after configuring your own credentials before enabling scheduled publishing.
- This archive does not access your Railway account or deploy anything. Publishing a template/button, attaching a Railway volume, entering provider credentials, and making a live first post require your accounts and authorization.
