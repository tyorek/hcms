FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      unbound openssh-server sudo bind9-dnsutils ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/bash hcms \
    && mkdir -p /home/hcms/.ssh /run/sshd /usr/local/sbin \
    && chmod 700 /home/hcms/.ssh \
    && echo 'hcms ALL=(root) NOPASSWD: /usr/local/sbin/hcms-unbound-apply' > /etc/sudoers.d/hcms \
    && chmod 440 /etc/sudoers.d/hcms
COPY hcms-unbound-apply /usr/local/sbin/hcms-unbound-apply
COPY unbound.conf /etc/unbound/unbound.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /usr/local/sbin/hcms-unbound-apply /entrypoint.sh \
    && unbound-control-setup -d /etc/unbound \
    && unbound-checkconf /etc/unbound/unbound.conf
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
