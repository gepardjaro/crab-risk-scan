# Synthetic fixture for --dockerfile-build-checks: the corrected form of ../failing/Dockerfile.
ARG BASE=alpine:3.20
FROM ${BASE} AS build
ENV APP_HOME=/app
ADD --checksum=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
    https://example.invalid/tool.tgz /tmp/tool.tgz
RUN --mount=type=secret,id=npm_token,env=NPM_TOKEN \
    npm ci

FROM ${BASE}
RUN apk add --no-cache curl \
 && curl -fsSL -o /tmp/install.sh https://example.invalid/install.sh \
 && echo "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  /tmp/install.sh" | sha256sum -c - \
 && sh /tmp/install.sh
COPY --from=build /tmp/tool.tgz /tmp/tool.tgz
USER 10001
