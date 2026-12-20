# Egress capture (LAB-4): tcpdump only. Runs with cap_drop ALL + cap_add NET_RAW in the harness
# network namespace; the pcap stays in its named volume and is never archived.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump \
 && rm -rf /var/lib/apt/lists/*
RUN dpkg-query -W -f '${Package}=${Version}\n' tcpdump > /opt/lab-packages.txt
