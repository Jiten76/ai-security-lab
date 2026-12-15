FROM python:3.12-slim

WORKDIR /app

# git: pip installs Yukti from a git URL pinned by commit hash (slim images lack git).
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

# Yukti (the governor) and its dependencies, pulled from the public repo.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY ailab ./ailab
COPY demo.py .

ENV PYTHONPATH=/app
