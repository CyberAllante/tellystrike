FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates && rm -rf /var/lib/apt/lists/*
ARG NUCLEI_VERSION=3.11.1
RUN curl -sSL -o /tmp/n.zip https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip \
 && unzip -o /tmp/n.zip nuclei -d /usr/local/bin && rm /tmp/n.zip && nuclei -update-templates -silent || true
RUN pip install --no-cache-dir tzdata
WORKDIR /app
COPY site site
COPY monday monday
ENV PYTHONUNBUFFERED=1
CMD ["python3", "monday/runner.py", "--watch", "60"]
