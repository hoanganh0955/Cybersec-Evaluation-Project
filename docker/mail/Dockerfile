FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    postfix dovecot-core dovecot-imapd dovecot-pop3d \
    mailutils netcat-openbsd iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY main.cf        /etc/postfix/main.cf
COPY dovecot.conf   /etc/dovecot/dovecot.conf
COPY setup.sh       /setup.sh
RUN chmod +x /setup.sh

EXPOSE 25 110 143
CMD ["/setup.sh"]
