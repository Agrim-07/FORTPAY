# FortPay risk model service (part 5). The trained model file is copied in at build time and is the ONLY model the
# service loads (a joblib/pickle file can run code when loaded, so it must never come from outside the image).
FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY fraud_model/ fraud_model/
COPY model/model.joblib model/model.joblib
RUN useradd --uid 10002 --no-create-home model
USER 10002
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=10 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=2)"
ENTRYPOINT ["uvicorn", "fraud_model.service:app", "--host", "0.0.0.0", "--port", "8000"]
