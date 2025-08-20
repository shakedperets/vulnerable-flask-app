# Dockerfile for Vulnerable Flask Application
# WARNING: This container contains intentional vulnerabilities!
# DO NOT USE IN PRODUCTION!

FROM python:3.9-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY app.py .

# Create directory for database
RUN mkdir -p /app/data

# Expose port
EXPOSE 5000

# Add health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:5000/ || exit 1

# Run the vulnerable application
# WARNING: Running with debug=True and on all interfaces (insecure)
CMD ["python", "app.py"]
