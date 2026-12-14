ARG BUILD_FROM=python:3.11-alpine
FROM ${BUILD_FROM}
RUN apk add --no-cache iproute2 iptables iputils python3
WORKDIR /app
COPY app /app/app
COPY bin /app/bin
COPY run.sh /run.sh
RUN chmod +x /app/bin/* /run.sh
CMD ["/run.sh"]
