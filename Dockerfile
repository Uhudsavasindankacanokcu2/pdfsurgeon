FROM rust:1.88-alpine AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM alpine:3.21
COPY --from=build /src/target/release/pdfsurgeon /usr/local/bin/pdfsurgeon
ENTRYPOINT ["pdfsurgeon"]
