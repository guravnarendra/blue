"""Production WSGI entry point; one Gunicorn worker owns the scheduler."""
from atexit import register
from app import create_app

app = create_app()
_runner = app.extensions["bluehour_runner"]
_runner.start()
register(_runner.stop)
