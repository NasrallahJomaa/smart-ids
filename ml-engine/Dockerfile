FROM python:3.10-slim

RUN apt-get update && apt-get install -y gcc git curl unzip && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 5000

CMD ["gunicorn", "-w", "4", "-b", "0.0.0.0:5000", "-t", "30", "--access-logfile", "-", "--error-logfile", "-", "api:app"]
