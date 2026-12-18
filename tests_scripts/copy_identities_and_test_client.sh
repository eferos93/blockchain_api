#!/bin/bash
# Script to copy identities from ../fabric/identities and run Go tests

set -e
shopt -s nullglob

# I assume that the network definition is in fabric/ folder at the same level as blockchain_api
SRC=../fabric/identities
network_identities=("$SRC"/*/*)
if [ ${#network_identities[@]} -eq 0 ]; then
    echo "No identities found in $SRC" >&2
    exit 1
fi

mkdir -p ./identities/

# Replace each identity the network generated, one folder at a time. Identities that only
# exist here, like the test user the API enrolls at startup, are kept.
for src in "${network_identities[@]}"; do
    rel=${src#"$SRC"/}
    sudo rm -rf "./identities/${rel:?}"
    sudo mkdir -p "./identities/$(dirname "$rel")"
    sudo cp -r "$src" "./identities/$rel"
done
sudo chown -R $USER:$USER ./identities/

echo "Identities copied. Running tests..."

# Load environment variables from .env before running tests
set -a
source .env
set +a

go test ./client -v
