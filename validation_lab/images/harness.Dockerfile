# Harness (LAB-4 build; scans stay refused until LAB-5). Python + requirements.txt exactly as
# pinned, the repository at the build's commit, and the lab CA added to the OS trust store and to
# this image's certifi bundle (architecture §4.2 "Lab CA trust"). Never on the host, never via env.
ARG BASE_IMAGE
ARG CERTS_IMAGE
FROM ${CERTS_IMAGE} AS certs
FROM ${BASE_IMAGE}
COPY requirements.txt /tmp/requirements.txt
RUN python -m pip install --no-cache-dir -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt \
 && useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin lab
COPY --from=certs /certs/ca.crt.pem /usr/local/share/ca-certificates/lilith-lab-ca.crt
RUN update-ca-certificates \
 && python -c "import certifi,shutil; open(certifi.where(),'a').write(open('/usr/local/share/ca-certificates/lilith-lab-ca.crt').read())"
COPY .python-version requirements.txt /lab/
COPY ZafiyetTaramasi/ /lab/ZafiyetTaramasi/
COPY validation_lab/ /lab/validation_lab/
# Named volumes copy this ownership when first created: only the lab user writes the mailbox.
RUN chmod -R a+rX /lab \
 && mkdir -p /lab-io/mailbox /lab-io/results \
 && chown 10001:10001 /lab-io/mailbox /lab-io/results
WORKDIR /lab
USER 10001:10001
