FROM python:3.12-slim
WORKDIR /app
COPY app.py .
RUN mkdir -p data
ENV PORT=3000
EXPOSE 3000
CMD ["python", "app.py"]
