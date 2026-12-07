#!/usr/bin/env bash
# Mimics the micro-agents Guest Supervisor sandbox environment against an OCI image
# to verify non-root execution, prompt ingestion (/run/prompt.md), and output delivery.
set -euo pipefail

IMAGE=""
PLATFORM=""
OUTPUT_MODE="file"
COMMAND=""
EXTRA_ARGS=""
PROMPT_TEXT="Smoke test: read /run/input.json and produce a valid JSON object with {\"ok\": true, \"echo\": \"smoke\"}."
LIVE_ENVS=()
ENV_FILE=""
CONTAINER_CLI="${CONTAINER_CLI:-}"

usage() {
  cat <<'EOF'
Usage: smoke-test-oci.sh --image <ref> --command <cmd> [options]

Options:
  --image <ref>           Local OCI image tag (e.g. local/opencode:dev) [required]
  --command <cmd>         Executable inside the image (e.g. opencode-ma) [required]
  --args "<args>"         Optional space-separated arguments for <cmd>
  --platform <plat>       Target platform (e.g. linux/amd64, linux/arm64)
  --output-mode <mode>    file | stdout_json (default: file)
  --prompt "<text>"       Custom prompt written to /run/prompt.md
  --live-env KEY=VAL      Inject env var for live LLM test (repeatable; enables live invocation)
  --env-file <path>       Pass env file for live LLM test (enables live invocation)
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --image) IMAGE="$2"; shift 2 ;;
    --platform) PLATFORM="$2"; shift 2 ;;
    --output-mode) OUTPUT_MODE="$2"; shift 2 ;;
    --command) COMMAND="$2"; shift 2 ;;
    --args) EXTRA_ARGS="$2"; shift 2 ;;
    --prompt) PROMPT_TEXT="$2"; shift 2 ;;
    --live-env) LIVE_ENVS+=("$2"); shift 2 ;;
    --env-file) ENV_FILE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -z "$IMAGE" || -z "$COMMAND" ]]; then
  echo "Error: --image and --command are required." >&2
  usage
  exit 2
fi

if [[ "$OUTPUT_MODE" != "file" && "$OUTPUT_MODE" != "stdout_json" ]]; then
  echo "Error: --output-mode must be 'file' or 'stdout_json'." >&2
  exit 2
fi

if [[ -z "$CONTAINER_CLI" ]]; then
  DOCKER_BIN="$(command -v docker 2>/dev/null || true)"
  PODMAN_BIN="$(command -v podman 2>/dev/null || true)"
  # In WSL2, ignore Windows DrvFs Docker Desktop interop (/mnt/*) when native podman is available.
  if [[ -n "$DOCKER_BIN" && "$DOCKER_BIN" != /mnt/* ]]; then
    CONTAINER_CLI="docker"
  elif [[ -n "$PODMAN_BIN" ]]; then
    CONTAINER_CLI="podman"
  elif [[ -n "$DOCKER_BIN" ]]; then
    CONTAINER_CLI="docker"
  else
    echo "Error: neither docker nor podman found in PATH." >&2
    exit 1
  fi
fi

TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

mkdir -p "$TMP_DIR/stage" "$TMP_DIR/out/artifacts" "$TMP_DIR/workspace"
printf '{"smoke_test": true, "message": "hello-micro-agents"}\n' > "$TMP_DIR/stage/input.json"
printf '%s\n' "$PROMPT_TEXT" > "$TMP_DIR/stage/prompt.md"
printf '# sample repo\n' > "$TMP_DIR/workspace/README.md"
chmod 0444 "$TMP_DIR/stage/input.json" "$TMP_DIR/stage/prompt.md"
chmod 0777 "$TMP_DIR/out" "$TMP_DIR/out/artifacts"

COMMON_RUN_ARGS=(
  run --rm
  --user 65532:65532
  --workdir /workspace
  -e "HOME=/tmp"
  -e "PATH=/opt/micro-agents/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  -e "MICRO_AGENTS_INPUT_PATH=/run/input.json"
  -e "MICRO_AGENTS_PROMPT_PATH=/run/prompt.md"
  -e "MICRO_AGENTS_OUTPUT_PATH=/run/output.json"
  -v "$TMP_DIR/stage/input.json:/run/input.json:ro"
  -v "$TMP_DIR/stage/prompt.md:/run/prompt.md:ro"
  -v "$TMP_DIR/out:/run/out:rw"
  -v "$TMP_DIR/out/artifacts:/run/artifacts:rw"
  -v "$TMP_DIR/workspace:/workspace:ro"
)

if [[ -n "$PLATFORM" ]]; then
  COMMON_RUN_ARGS+=(--platform "$PLATFORM")
fi

# Note: bind /run/output.json via a pre-created writable file inside $TMP_DIR/out
touch "$TMP_DIR/out/output.json"
chmod 0666 "$TMP_DIR/out/output.json"
COMMON_RUN_ARGS+=(-v "$TMP_DIR/out/output.json:/run/output.json:rw")

echo "==> [1/2] Guest-contract check (non-root UID 65532, CA bundle, staged /run/, binary PATH)"
if "$CONTAINER_CLI" run --rm ${PLATFORM:+--platform "$PLATFORM"} --entrypoint /bin/sh "$IMAGE" -c 'true' >/dev/null 2>&1; then
  "$CONTAINER_CLI" "${COMMON_RUN_ARGS[@]}" --entrypoint /bin/sh "$IMAGE" -ceu "
    command -v '$COMMAND' >/dev/null 2>&1 || { echo 'FAIL: command $COMMAND not found on safe PATH' >&2; exit 1; }
    test -r /etc/ssl/certs/ca-certificates.crt || { echo 'FAIL: /etc/ssl/certs/ca-certificates.crt missing or unreadable' >&2; exit 1; }
    test -r /run/prompt.md || { echo 'FAIL: /run/prompt.md unreadable as UID 65532' >&2; exit 1; }
    test -r /run/input.json || { echo 'FAIL: /run/input.json unreadable as UID 65532' >&2; exit 1; }
    test -w /run/output.json || { echo 'FAIL: /run/output.json unwritable as UID 65532' >&2; exit 1; }
    test -w /run/artifacts || { echo 'FAIL: /run/artifacts unwritable as UID 65532' >&2; exit 1; }
    test -w /tmp || { echo 'FAIL: /tmp unwritable as UID 65532' >&2; exit 1; }
    echo 'OK: guest-contract filesystem, PATH, and CA checks passed'
  "
else
  echo "Info: scratch image without /bin/sh detected; verifying direct executable invocation..."
  "$CONTAINER_CLI" "${COMMON_RUN_ARGS[@]}" --entrypoint "$COMMAND" "$IMAGE" --help >/dev/null 2>&1 \
    || "$CONTAINER_CLI" "${COMMON_RUN_ARGS[@]}" --entrypoint "$COMMAND" "$IMAGE" --version >/dev/null 2>&1 \
    || { echo "FAIL: scratch binary '$COMMAND' failed --help/--version as UID 65532" >&2; exit 1; }
  echo "OK: direct scratch binary invocation passed as UID 65532"
fi

LIVE_MODE=0
if [[ ${#LIVE_ENVS[@]} -gt 0 || -n "$ENV_FILE" ]]; then
  LIVE_MODE=1
fi

if [[ "$LIVE_MODE" -eq 1 ]]; then
  echo "==> [2/2] Live prompt-in / output-out mimic (output_mode=$OUTPUT_MODE)"
  LIVE_ARGS=("${COMMON_RUN_ARGS[@]}")
  for kv in "${LIVE_ENVS[@]}"; do
    LIVE_ARGS+=(-e "$kv")
  done
  if [[ -n "$ENV_FILE" ]]; then
    LIVE_ARGS+=(--env-file "$ENV_FILE")
  fi

  STDOUT_FILE="$TMP_DIR/stdout.log"
  STDERR_FILE="$TMP_DIR/stderr.log"

  # shellcheck disable=SC2086
  "$CONTAINER_CLI" "${LIVE_ARGS[@]}" --entrypoint "$COMMAND" "$IMAGE" $EXTRA_ARGS \
    >"$STDOUT_FILE" 2>"$STDERR_FILE"

  if [[ "$OUTPUT_MODE" == "file" ]]; then
    if [[ ! -s "$TMP_DIR/out/output.json" ]]; then
      echo "FAIL: output_mode=file expected non-empty /run/output.json" >&2
      echo "--- stdout ---" >&2; cat "$STDOUT_FILE" >&2
      echo "--- stderr ---" >&2; cat "$STDERR_FILE" >&2
      exit 1
    fi
    if command -v jq >/dev/null 2>&1; then
      jq empty "$TMP_DIR/out/output.json"
    elif command -v python3 >/dev/null 2>&1; then
      python3 -m json.tool "$TMP_DIR/out/output.json" >/dev/null
    fi
    echo "OK: live run produced valid JSON at /run/output.json:"
    cat "$TMP_DIR/out/output.json"
  else
    if [[ ! -s "$STDOUT_FILE" ]]; then
      echo "FAIL: output_mode=stdout_json received empty stdout" >&2
      cat "$STDERR_FILE" >&2
      exit 1
    fi
    LAST_JSON="$(awk 'NF { line = $0 } END { print line }' "$STDOUT_FILE")"
    if command -v jq >/dev/null 2>&1; then
      printf '%s\n' "$LAST_JSON" | jq empty
    elif command -v python3 >/dev/null 2>&1; then
      printf '%s\n' "$LAST_JSON" | python3 -m json.tool >/dev/null
    fi
    echo "OK: live run emitted parseable JSON on stdout:"
    printf '%s\n' "$LAST_JSON"
  fi
else
  echo "==> [2/2] Offline contract mimic (no API key supplied)"
  # Verify binary accepts --version or --help under non-root Guest Supervisor env
  if "$CONTAINER_CLI" "${COMMON_RUN_ARGS[@]}" --entrypoint "$COMMAND" "$IMAGE" --version >/dev/null 2>&1; then
    echo "OK: '$COMMAND --version' succeeded under Guest Supervisor env"
  elif "$CONTAINER_CLI" "${COMMON_RUN_ARGS[@]}" --entrypoint "$COMMAND" "$IMAGE" --help >/dev/null 2>&1; then
    echo "OK: '$COMMAND --help' succeeded under Guest Supervisor env"
  else
    echo "WARN: '$COMMAND' returned non-zero for --version/--help; verify CLI flags or rerun with --live-env" >&2
    exit 1
  fi
  # Mimic prompt read -> structured output delivery under UID 65532 when /bin/sh exists
  if "$CONTAINER_CLI" run --rm ${PLATFORM:+--platform "$PLATFORM"} --entrypoint /bin/sh "$IMAGE" -c 'true' >/dev/null 2>&1; then
    "$CONTAINER_CLI" "${COMMON_RUN_ARGS[@]}" --entrypoint /bin/sh "$IMAGE" -ceu '
      PROMPT_LEN=$(wc -c < "$MICRO_AGENTS_PROMPT_PATH" | tr -d " ")
      test "$PROMPT_LEN" -gt 0
      printf "{\"ok\":true,\"prompt_bytes\":%s}\n" "$PROMPT_LEN" > "$MICRO_AGENTS_OUTPUT_PATH"
    '
    test -s "$TMP_DIR/out/output.json"
    echo "OK: non-root prompt read & /run/output.json write mimic succeeded: $(cat "$TMP_DIR/out/output.json")"
  fi
  echo "Note: rerun with --live-env <API_KEY_VAR>=... to verify an end-to-end LLM prompt/output round-trip."
fi
