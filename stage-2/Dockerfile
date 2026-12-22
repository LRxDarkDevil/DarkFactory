FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 EXPOSURE_DATABASE=/app/exposure.sqlite3
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY *.py dashboard.html dashboard.css dashboard.js ./
EXPOSE 8080
STOPSIGNAL SIGINT
CMD ["python", "server.py"]
