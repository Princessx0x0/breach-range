# Range engine image (Cloud Run). Build from the REPO ROOT so both the agent package and
# the Terraform sandbox files are in context:
#   docker build -f range-engine/Dockerfile -t range-engine .
#
# Layout inside the image mirrors the repo (/app/agents/breach_range + /app/sandbox) so
# tools/terraform.py's SANDBOX_DIR (parents[3]/sandbox) resolves to /app/sandbox.
FROM python:3.12-slim

# Must be >= the version that last wrote the GCS state (local is 1.16.6); Terraform
# refuses state written by a newer CLI. sandbox requires >= 1.13.
ARG TERRAFORM_VERSION=1.16.6

# Terraform binary (the Defender's apply shells out to it).
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl unzip ca-certificates \
 && curl -fsSL "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" -o /tmp/tf.zip \
 && unzip /tmp/tf.zip -d /usr/local/bin \
 && rm /tmp/tf.zip \
 && apt-get purge -y unzip && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY range-engine/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Agent package (the logic) and the Terraform sandbox (for the apply).
COPY agents/breach_range /app/agents/breach_range
COPY sandbox /app/sandbox

# Pre-download providers at build time (no backend auth needed); the backend is
# initialized at startup when the Cloud Run service account is available.
RUN terraform -chdir=/app/sandbox init -backend=false -input=false

COPY range-engine/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

ENV PYTHONPATH=/app/agents \
    BREACH_RANGE_PROJECT=breach-range-1031 \
    PORT=8080
WORKDIR /app/agents
CMD ["/app/entrypoint.sh"]
