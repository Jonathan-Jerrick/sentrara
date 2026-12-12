# One image, two roles. The gateway and the worker share every module they
# import, so building them separately would mean maintaining two Dockerfiles
# that must never drift. The compose file picks the role with a command.
#
# Three stages. The models stage downloads the weights, exports the
# groundedness model from PyTorch and quantizes it; the deps stage resolves the
# runtime environment; the runtime stage copies the result and nothing else.
# Neither the downloads nor torch, transformers or onnx reach the image that
# ships, and the runtime stage checks that they did not.

# Pinned by digest; see docker-compose.yml for how to update.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS uv
COPY --from=ghcr.io/astral-sh/uv:0.9.9@sha256:f6e3549ed287fee0ddde2460a2a74a2d74366f84b04aaa34c1f19fec40da8652 /uv /usr/local/bin/uv


# ---------------------------------------------------------------------------
# models: download, export, quantize, verify. Thrown away afterwards.
# ---------------------------------------------------------------------------
FROM uv AS models

ENV PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/usr/local \
    # Running a script puts its own directory on sys.path, not the working
    # directory, so `app` would not be importable from infra/.
    PYTHONPATH=/build

WORKDIR /build

COPY pyproject.toml uv.lock ./
# `models` carries huggingface-hub, onnx, torch (CPU) and transformers, which
# exist only for this stage.
RUN uv sync --frozen --no-dev --no-install-project --extra models

# The registry is the single source of truth for which weights and which
# quantization, so the fetcher imports it rather than restating it.
COPY app/ml/ ./app/ml/
COPY app/core/ ./app/core/
COPY infra/fetch_models.py infra/models.lock.json ./infra/
# The evaluation sets: tokenizers are compared with transformers on these, and
# the groundedness export is checked against PyTorch on them.
COPY tests/fixtures/eval/ ./tests/fixtures/eval/
RUN touch app/__init__.py

# An optional prepared copy of the weights. Exporting the groundedness model
# from PyTorch is the heavy step, so a machine that has already produced the
# weights can hand them over instead. The fetcher skips whatever is present
# and still checks every file against infra/models.lock.json and every model on
# behaviour, so a stale or corrupted cache fails exactly like a bad download.
# `models/.keep` makes the COPY valid when the directory is otherwise empty.
COPY infra/models/ /models/

# `--build-arg WITH_MODELS=0` skips the weights and produces an image whose tier-1 detectors report
# degraded — the same path a corrupted download takes, and a legitimate
# deployment for anyone who wants tier 0 only. Tier 0 is unaffected either way:
# it is regex, and it is what catches a credential.
ARG WITH_MODELS=1

# Fails the build if a file differs from the lock, a tokenizer disagrees with
# the one its model was trained with, or a model no longer separates the cases
# it exists for. Those failures are silent at runtime, so they are caught here.
RUN mkdir -p /models \
    && if [ "$WITH_MODELS" = "1" ]; then \
         python infra/fetch_models.py /models && du -sh /models/*; \
       else \
         echo "WITH_MODELS=0: skipping weights, tier-1 detectors will degrade"; \
       fi


# ---------------------------------------------------------------------------
# deps: the runtime environment, without the model tooling
# ---------------------------------------------------------------------------
FROM uv AS deps

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/usr/local

WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project


# ---------------------------------------------------------------------------
# runtime
# ---------------------------------------------------------------------------
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime
# Debian's fixes for CVE-2026-124851 (zstd), CVE-2026-107494 and CVE-2026-124709
# (OpenSSL) and CVE-2026-136270 (glibc), until the pinned base image is rebuilt with them
# (infra/scan.sh fails on fixable HIGH and CRITICAL findings in every image).
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libzstd1=1.5.7+dfsg-1+deb13u1 \
       libssl3t64=3.5.10-1~deb13u1 openssl=3.5.10-1~deb13u1 \
       openssl-provider-legacy=3.5.10-1~deb13u1 \
       libc6=2.41-12+deb13u6 libc-bin=2.41-12+deb13u6 \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    MODEL_ROOT=/models \
    # ONNX Runtime spawns a thread pool per session by default. These already
    # run inside one, and nesting them multiplies threads by request
    # concurrency until the box spends its time context-switching.
    OMP_NUM_THREADS=1

WORKDIR /app

# Non-root. This process holds decrypted provider credentials in memory and sits
# in the request path of someone else's traffic; root inside the container is
# one escape away from root on the host. The user exists before the copies so
# they can be owned as they land: a `chown -R` afterwards writes a second copy
# of every file into a new layer, which for the weights is 700 MB.
RUN groupadd --gid 10001 sentrara && useradd --create-home --uid 10001 --gid 10001 sentrara

COPY --from=deps /usr/local /usr/local
COPY --from=models --chown=sentrara:sentrara /models /models

COPY --chown=sentrara:sentrara app/ ./app/
COPY --chown=sentrara:sentrara alembic/ ./alembic/
# The weights are ONNX and run on onnxruntime alone. If a dependency ever pulls
# a training framework into the runtime environment, the build stops here.
RUN python -c "import importlib.util as u, sys; leaked = [m for m in ('torch', 'transformers', 'gliner') if u.find_spec(m)]; sys.exit(f'build-only packages in the runtime image: {leaked}' if leaked else 0)"

COPY --chown=sentrara:sentrara alembic.ini ./
# The licences and credits of every model the image carries travel with it.
COPY --chown=sentrara:sentrara NOTICE ./NOTICE
# Evidence packs carry the offline verifier, so an auditor needs nothing else from us.
COPY --chown=sentrara:sentrara infra/verify_export.py ./infra/verify_export.py
RUN chown sentrara:sentrara /app
# Numeric, so a runtime that refuses root can see this is not root without a passwd lookup.
USER 10001:10001

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"]

# Migrations are not run here: the migrate service applies them as the owner
# role, which this process never holds.
#
# One worker process per container. Concurrency inside the process is asyncio.
# Measured on two CPUs: a second process added about 500 MB at
# peak, no speed (the detectors are CPU-bound), and in the worst case one was
# killed for memory; on the 4 GB instance two do not fit with 300 MB to spare.
# No Server header: naming the server and its version tells a scanner what to try.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--no-server-header"]
