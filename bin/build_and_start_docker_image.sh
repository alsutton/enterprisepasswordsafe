#!/bin/bash
#
# Build and start the Enterprise Password Safe Docker image.
#
# The image is built by the top-level Bazel target //:docker_image, which
# stages the build context hermetically from Bazel outputs (the repository
# Dockerfile and the deployable WAR). The container is then started with
# the EPS on port 8888.
#
# The database is configured through the EPS_* environment variables (see
# the README's Configuration section); by default the container runs an
# embedded Apache Derby database under /eps-db seeded with admin/admin.
set -e

bazel run //:docker_image

docker run -it --rm -p 8888:8080 eps:latest