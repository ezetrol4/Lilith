# Lab certificate authority and scenario certificates (LAB-4). Built by `controller prepare` only
# (acquisition phase); no container of this image runs while the lab is up.
# BASE_IMAGE must be the digest-pinned reference from compose/images.lock (python@sha256:...).
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/* \
 && dpkg-query -W -f '${Package}=${Version}\n' openssl > /opt/lab-packages.txt
COPY validation_lab/__init__.py /lab/validation_lab/__init__.py
COPY validation_lab/certgen/ /lab/validation_lab/certgen/
WORKDIR /lab
RUN python -m validation_lab.certgen --spec /lab/validation_lab/certgen/certs.toml --out /certs \
 && openssl version > /opt/lab-openssl.txt
