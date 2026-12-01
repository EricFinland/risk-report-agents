FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src \
    RISKREPORT_AGENT_CONTEXT=1

WORKDIR /app

# Unprivileged user. The agents only read /workspace/in and write /workspace/out.
RUN groupadd --system --gid 10001 agent \
    && useradd --system --uid 10001 --gid agent --no-create-home --shell /usr/sbin/nologin agent

COPY requirements.txt .
RUN pip install -r requirements.txt

# Code and contracts are owned by root and read-only for the agent.
COPY src/ src/
COPY schemas/ schemas/

USER agent
ENTRYPOINT ["python", "-m", "riskreport"]
