# Scanner image. Build it once, then scan anything you can mount.
#
#   docker build -f deploy/Dockerfile -t shai-hulud-radar .
#   docker run --rm -v /path/to/code:/scan:ro shai-hulud-radar /scan
#   docker run --rm -v /path/to/code:/scan:ro shai-hulud-radar --json /scan > report.json
#
# The image carries no runtime beyond BusyBox and bash, so it cannot execute
# anything it finds.

FROM alpine:3.20

RUN apk add --no-cache bash git

WORKDIR /opt/radar
COPY radar.sh /opt/radar/radar.sh
COPY iocs /opt/radar/iocs
RUN chmod +x /opt/radar/radar.sh

# A read-only root filesystem is fine; the scanner only writes to its temp dir.
ENV TMPDIR=/tmp

ENTRYPOINT ["/opt/radar/radar.sh"]
CMD ["/scan"]
