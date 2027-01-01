# The website as a container image. GitHub builds it, see .github/workflows/release.yml.
FROM docker.io/library/python:3.14.11-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
LABEL org.opencontainers.image.source=https://github.com/mumernadeem/version-time-machine
ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check --require-hashes -r requirements.txt
COPY website.py history.py recorder.py style.css ./
COPY explanations.py inside.py layers.py versions.py fixes.py explain.py describe.py looker.py first_seen.py ./
USER 65533:65533
EXPOSE 8321
CMD ["gunicorn", "--bind", "0.0.0.0:8321", "--workers", "1", "--threads", "8", \
     "--worker-tmp-dir", "/dev/shm", "--no-control-socket", "website:create_app()"]
