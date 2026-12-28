# The proof programs, built the same anywhere: the compiler comes in a container pinned by its digest, the crates from the lock file, and
# the paths are fixed. Run it with ../programs.sh.
FROM --platform=linux/amd64 risczero/risc0-guest-builder:r0.1.97.0@sha256:7ae0a27fa72b10fb5c1066005bd949ae43dc4ead8a284f2d6572b99c82ab4468 AS build
WORKDIR /src
COPY . .
ENV CARGO_TARGET_DIR=/target RISC0_FEATURE_bigint2="" \
    CC_riscv32im_risc0_zkvm_elf=/root/.risc0/cpp/bin/riscv32-unknown-elf-gcc CFLAGS_riscv32im_risc0_zkvm_elf="-march=rv32im -nostdlib"
# The flags are the ones risc0-build 3.0.8 gives a guest.
RUN export CARGO_ENCODED_RUSTFLAGS="$(printf '%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s' \
      -C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C link-arg=--fatal-warnings -C panic=abort --cfg 'getrandom_backend="custom"')" \
  && cargo +risc0 build --release --locked --target riscv32im-risc0-zkvm-elf --manifest-path zkvm/methods/guest/Cargo.toml
FROM scratch
COPY --from=build /target/riscv32im-risc0-zkvm-elf/release/aggregation /target/riscv32im-risc0-zkvm-elf/release/publish /target/riscv32im-risc0-zkvm-elf/release/selection /
