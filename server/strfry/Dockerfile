# strfry 1.1.3, built from source at a fixed commit.
FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates g++ git libflatbuffers-dev liblmdb-dev libsecp256k1-dev \
    libssl-dev libzstd-dev make perl libyaml-perl libtemplate-perl \
    libregexp-grammars-perl zlib1g-dev && rm -rf /var/lib/apt/lists/*
ARG STRFRY_COMMIT=16c00df04e264f4d68db5e10a48127f015c7824b
RUN git clone https://github.com/hoytech/strfry /build && cd /build \
    && git checkout "$STRFRY_COMMIT" && git submodule update --init \
    && make setup-golpe && make -j2

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    liblmdb0 libsecp256k1-1 libssl3t64 libzstd1 python3 zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 strfry \
    && install -d -o strfry /data
COPY --from=build /build/strfry /usr/local/bin/strfry
COPY strfry.conf /etc/strfry.conf
COPY --chmod=755 yarik-policy.py cleanup.sh /usr/local/bin/
USER strfry
ENTRYPOINT ["strfry"]
CMD ["relay"]
