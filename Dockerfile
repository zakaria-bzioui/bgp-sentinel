FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

# The collector writes events.jsonl and metrics.prom here.
VOLUME ["/data"]

# One-shot analysis of a stream file:
#   docker run -v $PWD/examples:/pol -v $PWD/stream.jsonl:/stream.jsonl bgp-sentinel \
#     run --policy /pol/watch.yml --stream /stream.jsonl --vrps /pol/vrps.json --store /data
# Live mode (needs the live extra installed in the image):
#   docker run bgp-sentinel run --policy /pol/watch.yml --store /data --live
ENTRYPOINT ["bgpsentinel"]
CMD ["--help"]
