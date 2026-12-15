#!/bin/sh
set -e

# Account password comes from the environment, so it is never baked into the image.
echo "deploy:${LAB_DEPLOY_PASSWORD:?LAB_DEPLOY_PASSWORD is required}" | chpasswd

# Forward auth logs to SOCAssist, and also to the Wazuh manager when one is configured.
{
  echo "auth,authpriv.* @${SYSLOG_TARGET:-backend}:${SYSLOG_PORT:-5514}"
  if [ -n "$WAZUH_SYSLOG_TARGET" ]; then echo "auth,authpriv.* @${WAZUH_SYSLOG_TARGET}:514"; fi
} > /etc/rsyslog.d/90-forward.conf

rm -f /run/rsyslogd.pid
rsyslogd
exec /usr/sbin/sshd -D
