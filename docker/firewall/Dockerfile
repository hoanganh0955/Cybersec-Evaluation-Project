FROM alpine:3.19

# Cài iptables + công cụ network debug
RUN apk add --no-cache iptables ip6tables iproute2 iputils tcpdump bash netcat-openbsd

COPY firewall.sh /firewall.sh
RUN chmod +x /firewall.sh

# Cần NET_ADMIN để chạy iptables (khai báo trong docker-compose)
CMD ["/firewall.sh"]
