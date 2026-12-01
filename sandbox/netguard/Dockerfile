FROM alpine:3.20
RUN apk add --no-cache iptables ip6tables
COPY netguard.sh /usr/local/bin/netguard.sh
RUN chmod 0555 /usr/local/bin/netguard.sh
ENTRYPOINT ["/usr/local/bin/netguard.sh"]
