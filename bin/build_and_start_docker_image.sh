#!/bin/bash
#
# Build a deployable image of the Enterprise Password Safe using the
# Bazel build and the Dockerfile in this repository.
set -e

# Build the deployable web application archive with Bazel and stage it at
# the path the Dockerfile expects (build/libs/enterprisepasswordsafe.war).
bazel build //src/main/webapp:eps_full_war
BAZEL_BIN_DIR="$(bazel info bazel-bin)"
mkdir -p build/libs
cp "$BAZEL_BIN_DIR/src/main/webapp/enterprisepasswordsafe.war" build/libs/enterprisepasswordsafe.war

docker build -t eps:latest .
docker run -it --rm -p 8888:8080 eps:latest
