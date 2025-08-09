FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt ./
RUN apt update && apt install -y netcat-openbsd
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ ./app
WORKDIR /app/app
COPY wait-for-db.sh /wait-for-db.sh
ENTRYPOINT ["/wait-for-db.sh"]
CMD ["python", "app.py"]
