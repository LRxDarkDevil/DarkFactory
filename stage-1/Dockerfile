FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 EXPOSURE_DATABASE=/app/exposure.sqlite3
COPY *.py ./
EXPOSE 8080
CMD ["python", "server.py"]
