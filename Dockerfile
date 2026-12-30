FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --disable-pip-version-check -r requirements.txt \
 && groupadd -g 10001 app && useradd -u 10001 -g app -M -s /usr/sbin/nologin app \
 && install -d -o app -g app -m 0700 /data
COPY dnsallow ./dnsallow
ENV DATA_DIR=/data DNS_LISTEN=0.0.0.0 ADMIN_LISTEN=0.0.0.0
USER app
VOLUME /data
EXPOSE 5300/udp 5300/tcp 8053/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["python", "-m", "dnsallow", "healthcheck"]
ENTRYPOINT ["python", "-m", "dnsallow"]
CMD ["serve"]
