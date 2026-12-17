# Athena Blockchain API

A Go HTTP API that connects a multi-institution research data platform to its Hyperledger Fabric network, where each dataset query is logged and charged against the user's privacy budget (ε).

- **What it does:** enrolls users with their organization's Fabric CA, keeps their keys in an encrypted keystore (files or HashiCorp Vault), and runs chaincode (smart contract) transactions and queries on their behalf, so callers never handle Fabric certificates.
- **Where it fits:** each organization in the network (Athena Research Center, Barcelona Supercomputing Center, University of Barcelona) runs its own instance. Calls come in through the Jolie [orchestrator](orchestrator/), which checks the user's Keycloak token, registers them on the network on first use, and routes the call to their institution's instance.
- **Endpoints:** documented in [openapi.yaml](openapi.yaml).

## Session Keys

This API uses gorilla/sessions for secure session management. You must provide two secure random keys as environment variables:

- `SESSION_AUTH_KEY`: Used for session authentication/signing (32 or 64 bytes, hex encoded)
- `SESSION_ENC_KEY`: Used for session encryption (16, 24, or 32 bytes, hex encoded)

### Generating Keys

A helper script is provided to generate these keys and store them in a `.env` file:

```bash
bash generate_session_keys.sh
```

It writes `SESSION_AUTH_KEY`, `SESSION_ENC_KEY` and a random `KEYSTORE_PASSWORD` to a new `.env` file.

> **Warning:** The script replaces any existing `.env`. Run it before adding the other settings, as in [Quick Start](#quick-start).

### Usage in Docker

When running your Docker container, make sure to load the `.env` file so the environment variables are available to your application:

```bash
docker run --env-file .env -p 3000:3000 your-api-image
```

The container also needs its organization's settings and identities, as described in [For Production Deployment](#for-production-deployment). Docker Compose loads `.env` for you.

> **Note:** For production, generate these keys once and keep them secret and persistent. If you generate new keys, all previous sessions will become invalid.

## Running with Docker Compose

This project uses Docker Compose profiles.

### Available Profiles

- **`test-filestore`**: Development and testing environment using file-based keystore
- **`test-vault`**: The same environment with the keystore in a HashiCorp Vault dev server. `run-compose.sh` doesn't cover it; start it with `docker-compose --profile test-vault up -d`.

### Prerequisites

The Fabric network itself is not part of this repository. Before starting, you need:

- **The Fabric network running.** The containers join its `fabric_dev` Docker network and reach the BSC peer and CAs there (`peer0.bsc.dt4h.com`, `ca_bsc`, `tlsca_bsc`).
- **The organization's identities in `./identities`.** [tests_scripts/copy_identities_and_test_client.sh](tests_scripts/copy_identities_and_test_client.sh) copies them from a sibling `../fabric` checkout, then runs the client tests.
- **A `standard_credentials.json` in the repository root.** It lists the identities the API loads into its keystore at startup, and the Docker build copies it into the image. Format: `{"organizations": {"bsc": {"identities": [{"name": "admin0", "organization": "bsc", "username": "admin0", "password": "<keystore password>"}]}}}`.

### Quick Start

1. **Create `.env`**: generate the keys, append the other settings from `.env.example`, then replace every remaining `<placeholder>` in `.env`:
   ```bash
   ./generate_session_keys.sh
   grep -vE '^(SESSION_AUTH_KEY|SESSION_ENC_KEY|KEYSTORE_PASSWORD)=' .env.example >> .env
   ```

2. **Start the environment**:

   ```bash
   # Start filestore test environment
   ./run-compose.sh test-filestore -d
   ```

### Helper Script Commands

Use the provided `run-compose.sh` script for easy management:

```bash
# Start test environment
./run-compose.sh test-filestore

# Show container status
./run-compose.sh status

# Stop all containers
./run-compose.sh stop

# Clean up everything (containers + volumes)
./run-compose.sh clean
```

### Running Only the API

To start the API without the orchestrator:

```bash
docker-compose --profile test-filestore up --build blockchain-api-filestore
```

## Keystore Configuration

The API supports two keystore backends: encrypted files and HashiCorp Vault.

### File-based Keystore

The file-based keystore loads keys and certificates directly from the filesystem.

- **Environment Variable**: `KEYSTORE_TYPE=file`
- **Configuration**: `KEYSTORE_CONFIG` (JSON). Example: `{"basePath":"/app/keystore_data"}`

### Vault Keystore

The Vault keystore encrypts each identity's key and certificates with Vault's Transit engine and stores the result in a KV v2 engine. At startup the API enables both engines and creates the Transit key if they are missing. See [VAULT_KEYSTORE.md](VAULT_KEYSTORE.md).

- **Environment Variable**: `KEYSTORE_TYPE=vault`
- **Configuration**: `KEYSTORE_CONFIG` (JSON). Example: `{"address":"http://vault:8200","token":"dev-root-token","mountPath":"secret","transitPath":"transit","transitKey":"blockchain-api-key"}`

### Environment Variables

- `KEYSTORE_TYPE`: Type of keystore (`file` or `vault`)
- `KEYSTORE_CONFIG`: Configuration for the keystore
- `KEYSTORE_PASSWORD`: Password for keystore operations

## Scripts and Tools

The project includes several helpful scripts:

### Session Key Generation
```bash
# Generate secure session keys for gorilla/sessions
./generate_session_keys.sh
```

### Docker Compose Management
```bash
# Easy Docker Compose profile management
./run-compose.sh [mode] [options]

# Examples:
./run-compose.sh test-filestore -d  # Start test environment
./run-compose.sh status             # Show container status
./run-compose.sh clean              # Clean up everything
```

## Development Workflow

### For Local Development
1. **Setup environment**: create `.env` as in [Quick Start](#quick-start), then start the test environment:
   ```bash
   ./run-compose.sh test-filestore -d
   ```

2. **Verify setup**:
   ```bash
   # Check container status
   ./run-compose.sh status

   # Check that the organization's identities loaded into the keystore
   docker logs blockchain-api 2>&1 | grep -i identity
   ```

3. **Develop and test**:
   - API: http://localhost:3000 (endpoints in [openapi.yaml](openapi.yaml), sample requests in [curls.txt](curls.txt))
   - Orchestrator: https://localhost:7000/executeTransaction (requests carry a Keycloak access token; HTTPS needs `orchestrator/certs/keystore.p12`, which is gitignored)
   - Vault UI (`test-vault` profile only): http://localhost:8200/ui, token `dev-root-token` by default

4. **Cleanup**:
   ```bash
   ./run-compose.sh clean
   ```

### For Production Deployment

There is no production Compose profile. Each organization runs its own instance of the image:

1. **Configure the instance for its organization**: set `ORG_NAME`, `MSP_ID`, `PEER_ENDPOINT`, `GATEWAY_PEER` and the CA variables (`FABRIC_CA_*` and `TLS_CA_*`; their defaults target BSC), plus the settings in `.env.example`. Mount the organization's identities at `/app/identities`. The `blockchain-api-filestore` service in [docker-compose.yml](docker-compose.yml) shows the BSC configuration.
2. **Use the Vault keystore**: set `KEYSTORE_TYPE=vault` and its `KEYSTORE_CONFIG`, as described in [Vault Keystore](#vault-keystore).
3. **Verify the CAs' TLS certificates**: set `FABRIC_CA_SKIP_TLS=false` and `TLS_CA_SKIP_TLS=false`; [TLS_SETUP.md](TLS_SETUP.md) covers the certificate options and lists all CA variables.
