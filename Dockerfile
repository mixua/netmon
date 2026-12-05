FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends nmap openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /var/lib/netmon --create-home netmon
COPY pyproject.toml README.md LICENSE /src/
COPY src /src/src
RUN pip install --no-cache-dir /src && rm -rf /src
USER netmon
ENV NETMON_CONFIG=/etc/netmon/config.yaml
ENTRYPOINT ["netsec"]
CMD ["syslog"]
