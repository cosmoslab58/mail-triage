install:
    python3 -m venv venv && venv/bin/pip install -q -r requirements-dev.txt

test:
    venv/bin/python -m pytest -q

lint:
    venv/bin/ruff check .

# classify the last N inbox messages of one account and print, no side effects
try account n="10":
    venv/bin/python triage.py try {{account}} {{n}}

# The hashed lockfile the image installs (requirements.lock, committed): requirements.txt's pins plus
# every transitive dependency, by hash, for amd64 and arm64 alike (--universal). Rerun after a pin change.
lock:
    uv pip compile requirements.txt --universal --upgrade --generate-hashes --python-version 3.13 --custom-compile-command "just lock" -o requirements.lock -q
