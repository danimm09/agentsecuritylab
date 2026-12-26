FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /opt/agentsl
COPY pyproject.toml README.md LICENSE ./
COPY agentsl ./agentsl
RUN python -m pip install --no-cache-dir "setuptools>=77.0.0" wheel \
    && python -m pip install --no-build-isolation "./.[yaml]" \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin agentsl

USER 10001:10001
ENTRYPOINT ["agentsl"]
CMD ["--help"]
