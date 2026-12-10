# Synthetic fixture for --dockerfile-build-checks: each CRAB-BUILD rule fires once.
ARG BASE=alpine:3.20
FROM ${BASE} AS build
ARG NPM_TOKEN
ENV APP_HOME=/app \
    DB_PASSWORD=changeme
ADD https://example.invalid/tool.tgz /tmp/tool.tgz

FROM ${BASE}
RUN apk add --no-cache curl \
 && curl -fsSL https://example.invalid/install.sh | sh
COPY --from=build /tmp/tool.tgz /tmp/tool.tgz
USER 10001
