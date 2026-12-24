FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt requirements-dev.txt ./
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY . .
RUN useradd --create-home agent && chown -R agent /app
USER agent
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]
