FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy backend requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source
COPY . .

# Ensure model directory exists and train base models if needed
RUN python -c "from app.ai_engine.train import train_and_save_models; train_and_save_models()"

# Expose API port and Honeypot Decoy ports
EXPOSE 8000 2222 2323 8080 1883 3306

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
