FROM alpine/git@sha256:9715cfe170c5ace9f686bf65e325bca30296b8ad7ba20a910e4db2df17a224d5 AS git
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPY --from=git /usr/bin/git /usr/bin/git-upload-pack /usr/bin/
COPY --from=git /lib/ld-musl-*.so.1 /lib/
COPY --from=git /usr/lib/libpcre2-8.so.* /usr/lib/libz.so.* /usr/lib/
COPY wheels /wheels
RUN pip install --no-index --no-cache-dir --find-links /wheels detect-secrets==1.5.0
COPY codeguard gitleaks trufflehog /usr/local/bin/
ENV PYTHONDONTWRITEBYTECODE=1 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null HOME=/tmp LC_ALL=C.UTF-8
ENTRYPOINT ["python","/bench/run.py"]
