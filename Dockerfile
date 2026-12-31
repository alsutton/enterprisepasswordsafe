# The EPS Docker image: Tomcat 9 on JDK 21 serving the deployable WAR as
# the root web application.
#
# This Dockerfile is built by the top-level Bazel target //:docker_image
# (tools/docker_image.sh), which stages a hermetic build context containing
# this file and the WAR produced by //src/main/webapp:eps_full_war. The
# context is generated from Bazel outputs only, so the image contents are
# fully determined by the build.

FROM tomcat:9.0-jdk21-openjdk-slim

# The application renders password images with AWT; fontconfig is the
# headless rendering support the JDK needs.
RUN apt-get update \
    && apt-get -y install --no-install-recommends fontconfig \
    && rm -rf /var/lib/apt/lists/*

# Serve EPS as the root web application.
RUN rm -rf /usr/local/tomcat/webapps \
    && mkdir /usr/local/tomcat/webapps
COPY enterprisepasswordsafe.war /usr/local/tomcat/webapps/ROOT.war

# Database configuration, read at runtime by the application
# (EnvironmentVariableBackedJDBCConfigurationRepository). The defaults
# stand up a self-contained test system: an embedded Apache Derby database
# (the Derby driver ships in the WAR's WEB-INF/lib) under /eps-db, seeded
# on first start with the default groups and the admin user (admin/admin).
# The username and password are deliberately set to empty strings rather
# than left unset: the configuration is only treated as complete when all
# five variables are present (non-null), and embedded Derby accepts any
# credentials.
#
# Override these variables to point EPS at an external database instead;
# see the README's Configuration section for the full table. Note that the
# JDBC driver for an external database must be present in the WAR's
# WEB-INF/lib: the image bundles the Derby and MariaDB/MySQL drivers.
ENV EPS_DATABASE_TYPE="Apache Derby"
ENV EPS_JDBC_DRIVER_CLASS="org.apache.derby.jdbc.EmbeddedDriver"
ENV EPS_JDBC_URL="jdbc:derby:/eps-db/pwsafe;create=true"
ENV EPS_DATABASE_USERNAME=""
ENV EPS_DATABASE_PASSWORD=""

# The embedded Derby database lives here. Mount a volume (e.g.
# -v eps-db:/eps-db) to keep the data between container restarts; without
# one the database is ephemeral, which suits a throwaway test system.
RUN mkdir /eps-db

EXPOSE 8080