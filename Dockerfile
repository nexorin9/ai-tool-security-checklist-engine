# AI Tool Security Checklist Engine - Dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source code
COPY src/ ./src/

# Create necessary directories
RUN mkdir -p /app/data /app/reports /app/templates

# Expose port
EXPOSE 8000

# Default command - run API server
CMD ["uvicorn", "ai_tool_security_checklist_engine.api:app", "--host", "0.0.0.0", "--port", "8000"]