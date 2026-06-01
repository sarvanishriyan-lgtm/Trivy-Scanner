#!/bin/sh
set -e

# Shared storage with dashboard (mount a volume at this path in Docker / Kubernetes).
WS="${TRIVY_WORKSPACE:-/data}"
export TRIVY_WORKSPACE="$WS"
export SCAN_PROFILE="${SCAN_PROFILE:-dev}"
export SKIP_DOCKER_CHECK=1

mkdir -p "$WS/data" "$WS/output/$SCAN_PROFILE"

echo "[scanner] Phase 1: fetch ECR image list -> ${WS}/data/images.json"
FETCH_ARGS=""
if [ -n "${AWS_REGION:-}" ]; then
  FETCH_ARGS="$FETCH_ARGS --region ${AWS_REGION}"
fi
if [ -n "${AWS_PROFILE:-}" ]; then
  FETCH_ARGS="$FETCH_ARGS --profile ${AWS_PROFILE}"
fi
if [ "${FETCH_ECR_ALL_TAGS:-}" = "1" ]; then
  FETCH_ARGS="$FETCH_ARGS --all-tags"
fi
if [ -n "${FETCH_ECR_SKIP_TAGS:-}" ]; then
  FETCH_ARGS="$FETCH_ARGS --skip-tags ${FETCH_ECR_SKIP_TAGS}"
fi
# shellcheck disable=SC2086
python scripts/fetch_ecr_images.py --output "$WS/data/images.json" ${FETCH_ARGS}

echo "[scanner] Phase 2: Trivy scans -> ${WS}/output/${SCAN_PROFILE}/"
WORKERS="${SCAN_MAX_WORKERS:-3}"
SCAN_ARGS=""
if [ -n "${AWS_PROFILE:-}" ]; then
  SCAN_ARGS="$SCAN_ARGS --profile ${AWS_PROFILE}"
fi
if [ "${SCAN_LATEST_PER_REPOSITORY:-}" = "1" ]; then
  SCAN_ARGS="$SCAN_ARGS --latest-per-repository"
elif [ "${SCAN_PER_ECR_IMAGE:-}" = "1" ]; then
  SCAN_ARGS="$SCAN_ARGS --per-ecr-image"
fi
# shellcheck disable=SC2086
python scan/scan_images.py --max-workers "$WORKERS" ${SCAN_ARGS}

echo "[scanner] Done."
