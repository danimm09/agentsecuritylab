FROM python:3.11-slim@sha256:a1b2c3d4e5f678901234567890abcdef1234567890abcdef1234567890abcdef
USER appuser
WORKDIR /app
COPY --chown=appuser:appuser . /app
RUN pip install --no-cache-dir -r requirements.txt
CMD ["python", "app.py"]