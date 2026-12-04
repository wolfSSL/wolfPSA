#!/bin/sh
# Clones the FreeRTOS sources the demo uses into <dir>, at the submodule
# commits of FreeRTOS/FreeRTOS 881f542f23.
set -eu

dir=${1:?usage: fetch.sh <dir>}
mkdir -p "$dir"

git clone -q --filter=blob:none --no-checkout --sparse \
    https://github.com/FreeRTOS/FreeRTOS.git "$dir/FreeRTOS"
git -C "$dir/FreeRTOS" sparse-checkout set --no-cone \
    /FreeRTOS-Plus/Source/Application-Protocols/network_transport/ \
    /FreeRTOS-Plus/Demo/coreMQTT_Windows_Simulator/ \
    /FreeRTOS-Plus/Source/Utilities/logging/
git -C "$dir/FreeRTOS" checkout -q 881f542f23a85141254a73b3326a66e24dfbcd31

for r in FreeRTOS-Kernel:89592801dd8b73329a7583719b7e3567b50910e5 \
        coreMQTT:76e9d89cb8e2fb4cff965329d835594cebebf618 \
        backoffAlgorithm:0b4f9920fa28faba02815521f10b31a3443eaf59; do
    n=${r%%:*}
    git init -q "$dir/$n"
    git -C "$dir/$n" fetch -q --depth 1 "https://github.com/FreeRTOS/$n.git" \
        "${r#*:}"
    git -C "$dir/$n" checkout -q FETCH_HEAD
done
