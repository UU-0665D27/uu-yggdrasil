cargo b --release --target x86_64-pc-windows-gnu --all-targets
cargo b --release --target x86_64-unknown-linux-gnu  --all-targets
cargo b --release --target x86_64-unknown-linux-musl  --all-targets

#export PATH="/opt/mipsel-linux-muslsf-cross/bin:$PATH"

# для cc-rs (ring и др.):
#export CC_mipsel_unknown_linux_musl="mipsel-linux-muslsf-gcc"
#export AR_mipsel_unknown_linux_musl="mipsel-linux-muslsf-ar"
#export CXX_mipsel_unknown_linux_musl="mipsel-linux-muslsf-g++"

#which mipsel-linux-muslsf-gcc
#mipsel-linux-muslsf-gcc --version | head -1
