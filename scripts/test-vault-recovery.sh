#!/usr/bin/env bash
# Requires ipfs, haven-vault, the Android SDK and cached Gradle dependencies.
set -eu
cd "$(dirname "$0")/.."
export FOC_TEST_EMPTY_VAULT
FOC_TEST_EMPTY_VAULT=$(mktemp -d /tmp/foc-recovery.XXXXXX)
export IPFS_PATH="$FOC_TEST_EMPTY_VAULT/kubo-offline"
touch "$FOC_TEST_EMPTY_VAULT/synthetic-test-only"
ipfs --offline init --empty-repo --profile=test,autoconf-off,announce-off
chmod 700 "$IPFS_PATH"
ipfs config Addresses.API "/unix$IPFS_PATH/admin.sock"
ipfs config Addresses.Gateway /ip4/127.0.0.1/tcp/31854
ipfs config --json Gateway.NoFetch true
ipfs config --json Gateway.NoDNSLink true
printf 'synthetic!' | ipfs --offline block put --cid-codec=raw
daemon=
vault=
cleanup() {
    if [ -n "$vault" ]; then kill "$vault" 2>/dev/null || true; fi
    if [ -n "$daemon" ]; then kill "$daemon" 2>/dev/null || true; fi
    wait || true
}
trap cleanup EXIT
ipfs --offline daemon --routing=none &
daemon=$!
for i in {1..80}; do
    test -e "$IPFS_PATH/api" && test -S "$IPFS_PATH/admin.sock" && break
    sleep 0.1
done
test -S "$IPFS_PATH/admin.sock"
kill -0 "$daemon"
haven-vault advertise "$FOC_TEST_EMPTY_VAULT" lo 127.0.0.1:31854 &
vault=$!
export FOC_TEST_KUBO_PORT=31854 FOC_TEST_VAULT_DISCOVERY=1
java -classpath gradle/wrapper/gradle-wrapper.jar org.gradle.wrapper.GradleWrapperMain \
    :foc-cache:assembleDebug :foc-cache:testDebugUnitTest --tests '*RawContentReaderTest' \
    --tests '*CarV1Test' --tests '*Fbl*Test' --tests '*PieceCidVerifierTest' \
    --tests '*ConnectivityMonitorTest' --tests '*PieceResponseValidationTest' --tests '*FocCacheTransformTest' \
    --offline --no-daemon --max-workers=2 -Pkotlin.compiler.execution.strategy=in-process \
    --no-build-cache --rerun --quiet
kill -0 "$vault"
