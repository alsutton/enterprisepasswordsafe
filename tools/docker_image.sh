#!/usr/bin/env bash
#
# Builds the EPS Docker image from a hermetically staged build context.
#
# The context directory (a temporary directory) contains the repository
# Dockerfile and the deployable WAR produced by
# //src/main/webapp:eps_full_war, both provided as Bazel data dependencies
# of the //:docker_image target. The image build therefore depends only on
# Bazel outputs, not on any manually staged files.
#
# Usage:
#   bazel run //:docker_image              # builds eps:latest
#   bazel run //:docker_image -- eps:tag   # builds a custom tag
set -euo pipefail

IMAGE_TAG="${1:-eps:latest}"

if ! command -v docker >/dev/null 2>&1; then
    echo "docker_image: the docker command was not found on PATH." >&2
    exit 1
fi

# Locate the runfiles workspace root: the directory holding the Dockerfile
# and the deployable WAR. Under `bazel run` the process starts inside the
# runfiles tree (the working directory is the runfiles _main directory);
# when the built executable is run directly, the runfiles tree lives next
# to the launcher script.
LAUNCHER_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
CANDIDATE_ROOTS=("$(pwd)" "$LAUNCHER_PATH.runfiles/_main")

WORKSPACE_ROOT=""
for candidate in "${CANDIDATE_ROOTS[@]}"; do
    if [[ -f "$candidate/src/main/webapp/enterprisepasswordsafe.war" \
       && -f "$candidate/Dockerfile" ]]; then
        WORKSPACE_ROOT="$candidate"
        break
    fi
done

if [[ -z "$WORKSPACE_ROOT" ]]; then
    echo "docker_image: could not find the deployable WAR and Dockerfile in the" >&2
    echo "docker_image: runfiles tree. Build this target with" >&2
    echo "docker_image: 'bazel run //:docker_image' so Bazel stages its inputs." >&2
    exit 1
fi

CONTEXT_DIR="$(mktemp -d)"
trap 'rm -rf "$CONTEXT_DIR"' EXIT

cp "$WORKSPACE_ROOT/Dockerfile" "$CONTEXT_DIR/Dockerfile"
cp "$WORKSPACE_ROOT/src/main/webapp/enterprisepasswordsafe.war" \
   "$CONTEXT_DIR/enterprisepasswordsafe.war"

echo "docker_image: building $IMAGE_TAG from the staged context $CONTEXT_DIR"
docker build -t "$IMAGE_TAG" "$CONTEXT_DIR"