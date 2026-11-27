FROM python:3.11-slim
WORKDIR /app
COPY pyproject.toml ./
COPY agents ./agents
RUN pip install --no-cache-dir -e .
CMD ["python", "-m", "agents.run", "all"]
