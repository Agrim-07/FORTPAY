# FortPay alerter (part 4). Small Python image; runs as a non-root user.
FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY alerter/ alerter/
RUN useradd --uid 10001 --no-create-home alerter
USER 10001
HEALTHCHECK NONE
ENTRYPOINT ["python", "-m", "alerter"]
CMD ["run"]
