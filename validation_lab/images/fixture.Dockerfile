# LVT fixtures, lab DNS, NS fixtures and the honeypot (LAB-4): stdlib + the pinned dnspython.
# They never execute input (canned responses from specs). Runs as uid 10001, read-only root.
ARG BASE_IMAGE
ARG CERTS_IMAGE
FROM ${CERTS_IMAGE} AS certs
FROM ${BASE_IMAGE}
COPY requirements.txt /tmp/requirements.txt
RUN grep -E '^dnspython==' /tmp/requirements.txt > /tmp/fixture-requirements.txt \
 && python -m pip install --no-cache-dir --no-deps -r /tmp/fixture-requirements.txt \
 && rm /tmp/requirements.txt /tmp/fixture-requirements.txt \
 && useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin lab
COPY validation_lab/__init__.py /lab/validation_lab/__init__.py
COPY validation_lab/fixtures/ /lab/validation_lab/fixtures/
# Leaf keys and chains only: the CA and intermediate keys stay in the certgen image.
COPY --from=certs /certs/tls-*.pem /certs/
RUN chmod -R a+rX /lab /certs
WORKDIR /lab
USER 10001:10001
