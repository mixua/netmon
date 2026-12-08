FROM python:3.11-slim
# match the host user that owns the mounted data/keys: --build-arg UID=$(id -u)
ARG UID=10001 GID=10001
RUN apt-get update && apt-get install -y --no-install-recommends nmap openssh-client iputils-ping libcap2-bin \
 && setcap cap_net_raw+p /usr/bin/ping \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid $GID netmon \
 && useradd --uid $UID --gid $GID --home-dir /var/lib/netmon --create-home netmon
COPY pyproject.toml README.md LICENSE /src/
COPY src /src/src
COPY skills /usr/share/netmon/skills
RUN pip install --no-cache-dir --timeout 120 --retries 10 /src && rm -rf /src
USER netmon
ENV NETMON_CONFIG=/etc/netmon/config.yaml NETMON_SKILLS=/usr/share/netmon/skills
ENTRYPOINT ["netsec"]
CMD ["syslog"]
