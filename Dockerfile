# Reproduces all statistics and figures from the logged run:
#   docker build -t llm-vuln-repair . && docker run --rm llm-vuln-repair
# (The LLM run itself needs a GPU: see run_experiment.ipynb.)
FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /repo
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["bash", "run_all.sh"]
