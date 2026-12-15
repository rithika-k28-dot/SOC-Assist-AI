# Real OpenSSH server that forwards its real auth logs by syslog. Used to verify SOCAssist with
# genuine log data. Published on localhost only; never expose this container.
FROM debian:12-slim

RUN apt-get update && apt-get install -y --no-install-recommends openssh-server rsyslog \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd \
    && sed -i '/imklog/s/^/#/' /etc/rsyslog.conf \
    && useradd -m -s /bin/bash deploy && useradd -m -s /bin/bash alice && useradd -m -s /bin/bash svc_backup

COPY sshd-lab.conf /etc/ssh/sshd_config.d/lab.conf
COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh

EXPOSE 22
CMD ["/entrypoint.sh"]
