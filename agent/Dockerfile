# Pinned by digest: the image only changes when this line does.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
RUN useradd --uid 10001 --no-create-home agent && mkdir -p /data && chown agent /data
USER agent
EXPOSE 8080
# --proxy-headers trusts X-Forwarded-* only from 127.0.0.1 (uvicorn's default).
# Signature checks use PUBLIC_BASE_URL, never a client-supplied Host header.
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--no-server-header", "--limit-concurrency", "64"]
