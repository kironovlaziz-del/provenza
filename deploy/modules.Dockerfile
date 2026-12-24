# Provenza backend image with installed module packages (docs/modules.md):
# one more layer on the image deploy/backend.Dockerfile makes. Built by
# deploy/scripts/lib.sh build_images, only when a package is installed.
# Build context: the packages, each in its own directory.

ARG BASE
FROM ${BASE}
USER root
COPY . /tmp/packages/
# Nothing is downloaded: a package brings what it needs (python/deps), and may
# not change a version Provenza itself runs with (the constraints).
RUN set -eu; \
    for p in /tmp/packages/*/; do \
      pip freeze --exclude-editable > /tmp/constraints.txt; \
      pip install --no-cache-dir --disable-pip-version-check --no-index \
        --find-links "${p}python/deps" --constraint /tmp/constraints.txt "${p}"python/*.whl; \
    done; \
    rm -rf /tmp/packages /tmp/constraints.txt
USER provenza
