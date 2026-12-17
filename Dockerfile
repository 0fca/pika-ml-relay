FROM python:3.13-bookworm

COPY src/ /app/src
COPY lib /app/lib
COPY misc /app/misc
COPY config.json /app/config.json
COPY makefile /app/makefile
COPY tests/ptr_smoke.c /app/tests/ptr_smoke.c
COPY tests/ptr_acceptance.py /app/tests/ptr_acceptance.py

RUN mkdir /app/www /app/tools /app/python
RUN mkdir -p /app/log

RUN apt-get update
RUN apt-get -y install make gcc libcurl4-gnutls-dev zlib1g zlib1g-dev build-essential libffi-dev\
    libssl-dev libjson-c-dev libc6-dev libsqlite3-dev tesseract-ocr tesseract-ocr-pol

ENV PATH="/app/python:${PATH}"
WORKDIR /app
RUN make && gcc -std=c11 -O2 -Wall -Wextra -Werror src/ptr_client.c tests/ptr_smoke.c -lcurl -o /app/tmp/ptr-smoke
WORKDIR /app/tools
WORKDIR /app
ENTRYPOINT [ "/app/tmp/pika_ml_relay", "-w=1", "-t=8", "-cfg=/app/config.json", "-ping=5", "-llog=1" ,"-www=/app/www", "-v"]
