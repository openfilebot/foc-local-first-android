# foc-local-first-android

[![Maven Central](https://img.shields.io/maven-central/v/io.github.haven-hvn/foc-cache.svg)](https://central.sonatype.com/artifact/io.github.haven-hvn/foc-cache)

A Kotlin/Android library that gives you the **local-first, retrieve-from-network-on-miss**
UX from the Logos storage module (`logos-storage-nim`'s `NetworkStore` + `RepoStore`),
retargeted at **Filecoin Onchain Cloud** content uploaded via `synapse-sdk`.

Design mirrors the three retrieval paths documented in the
[FOC Retrieval reference](https://docs.filecoin.cloud/core-concepts/retrieval/):

| Path | Source | Latency | When to use |
|------|--------|---------|-------------|
| **Direct SP `/piece`** | Storage provider Curio HTTP API | Seconds | Default. No egress charge. |
| **FilBeam CDN `/piece`** | Filecoin Beam cache (per-wallet subdomain) | Milliseconds | `withCDN` data sets. Metered egress. |
| **IPFS `/ipfs`** | SP `/ipfs` + IPFS trustless gateways | Varies | `withIPFSIndexing` data sets. |

## Architecture

```
FocCache (public API)
 └── NetworkStore (local-first orchestration + in-flight coalescing)
      ├── LocalStore     ── disk-backed cache: LRU + TTL + quota (SQLite meta)
      └── RemoteStore    ── hedged parallel race across all applicable paths:
           ├── (1) FilBeam URL (only if PieceRef.cdnEnabled)
           ├── (2) Direct SP /piece — every provider copy
           └── (3) IPFS /ipfs — only if PieceRef.ipfsIndexed:
                 ├── SP /ipfs endpoints
                 ├── Explicit trustless gateways
                 └── Gateways discovered via Delegated Routing v1 (Amino DHT + IPNI)
```

## Reliability model (why HTTP, not Bitswap)

The FOC doc puts it plainly: "Filecoin Onchain Cloud is built for a **store and
serve** model, where every piece you store stays retrievable over HTTP for the
life of its data set." Reliability at scale comes from three properties baked
into FOC, all HTTP-native:

1. **Location independence via PieceCID.** The same content is addressable across
   many providers and CDN edges.
2. **≥2 SPs per piece** (pricing minimum). Retrieval routes around a slow or
   offline provider. Our `RemoteStore` hedges across all copies in parallel.
3. **Verifiable downloads.** Every SDK response is checked against the PieceCID.
   Tampering is detected before it reaches the app. *(This library's MVP
   trusts the transport; PieceCID verification is queued — see caveats.)*

Bitswap would add **reach** (peers with no gateway), not **reliability**.
FilBeam, `synapse.download`'s SP-parallel probes, and the retrieval SLA are all
HTTP by design. This library follows the same pattern:
`synapse.download`'s "probes providers in parallel and downloads from the first
one that confirms it has the piece" is precisely what `RemoteStore.hedgedRace`
does.

### Multi-provider hedged race

1. Fire the first candidate (FilBeam if `cdnEnabled`, otherwise the primary SP).
2. Every `hedgeDelay` (default 200 ms), start another candidate in parallel,
   up to `maxParallelFetches` at once (default 3).
3. First candidate to return bytes wins; the rest are cancelled cleanly.

Staircase-start (vs. "fan out immediately") is deliberate on mobile: a fast
FilBeam hit or a nearby SP typically finishes before backups are even opened,
saving cellular bytes. Set `Config.hedgeDelay = Duration.ZERO` for maximum
aggressiveness.

## Provider discovery (like `ipfs-check`)

When a `PieceRef` has no explicit `providerServiceUrls` — the common case for
third-party uploaders, who publish only a `piece` locator — the library resolves
the piece's storage providers from **Filecoin's on-chain ServiceProviderRegistry**,
writer-independently (`FilecoinRegistry`):

1. `eth_call` `getProvidersByProductType(PDP, onlyActive)` on the registry for the
   piece's network (`FocChain.MAINNET` / `CALIBRATION`), decoding each provider's
   `serviceURL` capability (hex-encoded UTF-8 on chain). The registry read is cached
   per network (`Config.registryCacheTtl`).
2. HEAD-probe `{serviceURL}/piece/{pieceCid}` across those providers; the ones that
   answer 2xx become direct-SP candidates in the hedged race. Probes run in parallel
   (up to `Config.probeConcurrency`, default 16), stop as soon as two providers answer
   (FOC stores at least two copies), and each is bounded by `Config.probeTimeout`.
   Resolutions are cached per `(chain, pieceCid)` for `Config.pieceResolutionTtl`, so
   an availability probe and the fetch that follows do not both walk the registry.

This is the Kotlin port of `@filoz/synapse-core`'s `chainResolver` +
`findPieceOnProviders`. It requires no provider list in the entity, so it works for
any uploader. Set `Config.enableChainProviderResolution = false` to disable it.

When a `PieceRef` is `ipfsIndexed`, `ProviderResolver` queries **Delegated
Routing v1** (`GET /routing/v1/providers/{cid}`) at `https://delegated-ipfs.dev`
by default — the HTTP-shaped front door for the **Amino DHT + IPNI**, which is
what `ipfs-check-main/dht.go` uses directly. Swap to a self-hosted Kubo
(`Routing.Type=autoclient`) or Storacha `someguy` via `Config.routingEndpoint`.

Providers advertising `transport-ipfs-gateway-http` are turned into HTTPS
origins by parsing their multiaddrs (`/dns4/host/tcp/443/https`, etc.) and
added to the hedged race for the IPFS path.

## Public API

- `get(ref)` — local-first fetch; returns cached bytes if fresh, else races the network.
- `stream(ref)` — same but as `Flow<ByteArray>`; backed by the local store so
  re-reads are hits.
- `exists(pieceCid)` — pure local check, no network.
- `isAvailable(ref)` — remote availability check on response headers; see below.
- `fetch(ref)` — background warm-up; useful before entering offline mode.
- `remove(pieceCid)` — evict from local cache.
- `space()` — quota / used / count.
- `FblReader(rootCid, fetchBlock)` — range reads over a Flexible Byte Layout
  (`fbl-v1`) tree, for files stored as many pieces under one root CID; see below.
- `openFbl(rootCid, manifestRef)` — open a large file end to end: fetch the
  manifest piece, rebuild the leaf→piece index from it, and range-read the
  file as one object; see below.

## FBL — files larger than one piece

Files over the ~1 GiB single-piece cap are stored as many pieces under one
root CID using the Flexible Byte Layout (`Fbl.LAYOUT_ID = "fbl-v1"`, shared
with the Python/TypeScript codecs in haven-aol). `FblReader` resolves that
root into its leaf pieces and serves exact range reads:

```kotlin
val reader = FblReader(rootCidBytes) { cid -> resolveAndFetch(cid) }
val size = reader.size()              // declared hint — see warning below
val bytes = reader.readAt(offset, length)  // blocking; call off the main thread
```

You supply the whole-block `fetchBlock` (CID bytes → bytes); back it with
`get(ref)` / `openSeekable(ref)` by resolving each CID to the `PieceRef`
under which that block was stored. Sub-piece HTTP ranges are never
required. Intermediate tree nodes are cached per reader instance; leaf
bytes aren't. The reader accepts bare-bytes, single-link, and inline-bytes
forms, verifies every fetched leaf against its declared length, and caps
tree depth (`Fbl.MAX_DEPTH`) and leaf count (`Fbl.MAX_LEAVES`).

Apps normally don't wire that fetcher by hand. Uploads store the FBL
blocks plus an ordered leaf→piece index in one manifest piece (for Haven
uploads, the gated record's existing `piece` locator points at it), and
`FocCache.openFbl` resolves the whole layout through the cache:

```kotlin
val reader = cache.openFbl(rootCid, PieceRef(manifestPieceCid, 0, emptyList()))
val bytes = reader.readAt(offset, length)  // blocking; call off the main thread
```

`openFbl` unwraps the manifest's single-block CAR (`CarV1`), rebuilds the
leaf list from the manifest's `haven_fbl_piece_index` block
(`FblManifest.leafPiecesFromManifest`), serves intermediate nodes from
the manifest, and fetches each leaf's piece local-first. A piece with no
index block isn't an FBL manifest — `openFbl` throws
`FblInvalidNodeException` and the caller keeps its legacy single-piece
path. `FblCids.isFblRootCandidate` (dag-cbor roots only) is a cheap
pre-filter for deciding whether to try; the index block is the proof.

**Length is not secure** (FBL spec): declared lengths are hints verified
leaf-by-leaf on read. Never use `size()` for quota, billing, buffer
allocation, or piece-size accounting — use actual piece sizes for those.
Correctness is pinned to the shared `fbl-vectors.json` vectors from
haven-aol (copied into `foc-cache/src/test/resources/`).

## `PieceRef` — what the app persists

```kotlin
data class PieceRef(
  val pieceCid: String,
  val size: Long,
  val providerServiceUrls: List<String>,   // Curio /piece and /ipfs base URLs (≥2 in FOC)
  val walletAddress: String? = null,        // required for FilBeam URL
  val cdnEnabled: Boolean = false,          // set to true iff uploaded withCDN
  val chain: FocChain = FocChain.MAINNET,   // MAINNET or CALIBRATION — picks FilBeam host
  val ipfsIndexed: Boolean = false,         // set to true iff uploaded withIPFSIndexing
  val unixFsRoot: String? = null,           // UnixFS root CID for /ipfs path
  val trustlessGateways: List<String> = DEFAULT_GATEWAYS,
)
```

Populate `cdnEnabled` / `ipfsIndexed` from the `withCDN` / `withIPFSIndexing`
options you passed to `synapse.storage.upload`. `walletAddress` and `chain` come
from the wallet used at upload time. `filBeamUrl` on `PieceRef` builds the
`https://<address>.filbeam.io/<pieceCid>` (or `.calibration.filbeam.io`) URL
automatically.

## What's out of scope

- **Uploads.** Happen via `synapse-sdk` (browser/WebView with Reown wallet, or
  a small Node backend). Mobile app persists the returned `PieceRef`.
- **PieceCID / CommP verification.** Required for parity with `synapse.download`
  ("validates the bytes against the PieceCID"). Queued for a follow-up — needs
  an FR32-padded Merkle root computation over the streamed bytes.
- **FilBeam egress accounting.** The doc shows `synapse.filbeam.getDataSetStats`
  for quota inspection; add a tiny helper if you need to surface remaining
  quota in-app.
- **USDFC / EIP-712 signing.** Only relevant for uploads or FilBeam metering,
  neither of which run in this library.

## Bitswap / libp2p-native retrieval (still v2, and now optional-er)

The FOC doc confirms the default and correct answer is HTTP. If you later need
to fetch from peers that expose only `transport-bitswap` (no gateway), the
`Retriever` interface lets you plug one in without touching `NetworkStore` or
`LocalStore`. Recommended options in preferred order: [Nabu](https://github.com/peergos/nabu)
(built on jvm-libp2p, ships kad-dht + Bitswap), then `iroh` via Rust FFI. Raw
`jvm-libp2p` alone doesn't ship kad-dht or Bitswap and isn't practical to build
on directly.

## Wiring into an Android project

### First use with only a PieceCID (0.17.0)

When encrypted playback has no local CAR or remembered root, call
`cache.recoverVaultPiece(piece, policy)` after enabling discovery. It performs
no public fetch and returns a file only for a new verified installation. It
does nothing for DeviceOnly and RemoteOnly. A miss is not proof of absence.
Never widen LocalOnly after a miss. Recheck local state if another reader
may have installed the piece.

Vault 0.3 answers an exact unicast lookup for the hashed PieceCID. The hint
is not trusted. The client streams the whole raw block into a temporary
canonical CAR, checks SHA-256 and PieceCIDv2, then installs it under quota.
This first read therefore needs room for one piece. For wrapped multipart
media it recovers the manifest piece, not every leaf. Subsequent playback
can use the existing range readers and FEE verification. No catalog change,
public lookup or new credential is needed.

Run `bash scripts/test-vault-recovery.sh` with the Vault and Kubo binaries
on PATH for a disposable offline loopback test.

### Trusted Vault discovery and transport (0.16.0 source)

Use the application's approved Wi-Fi or Ethernet `Network` and its assigned
private IPv4 address. Discovery is disabled until enabled for that network:

```kotlin
cache.enableLanDiscovery(connectivityManager, trustedNetwork, localIpv4,
    discoveryMillis = 500, gatewayTimeoutMillis = 3000)
cache.openRawContent(content, RetrievalPolicy.LocalOnly).use { reader ->
    val ciphertext = reader.readAt(offset, count)
    // Authenticate complete FEE chunks before releasing plaintext.
}
```

Only LocalOnly and LocalFirst discover after a raw device miss and any
configured gateways. The client expects the uncompressed single-response
DNS-SD profile from `haven-vault advertise`, not general-purpose mDNS.
Do not enable app-wide cleartext or add a network security XML exception.
Only the Vault raw-block reader uses direct HTTP sockets. It binds each
connection to the approved Network, accepts numeric private IPv4 peers on the
source subnet only, and never uses DNS, proxies, redirects or credentials.
The CID and byte range are visible on the LAN; the payload remains encrypted.
Public retrieval and the app's HTTPS settings are unchanged.

For explicitly configured gateways without discovery, first call
`cache.enableLanTransport(connectivityManager, trustedNetwork, localIpv4)`
instead of `enableLanDiscovery`. Unbound private gateways no longer use the
default network. No gateway address is needed for automatic discovery.

Before enabling either mode, check `cache.needsLanPermission(context)`.
If true, request `android.permission.ACCESS_LOCAL_NETWORK` from the app UI
and wait for the grant. The library declares it but never prompts.
On denial, leave LAN disabled and retain the original policy: LocalOnly
must not fall back to public sources. See the
[Android local network permission guide](https://developer.android.com/privacy-and-security/local-network-permission).

Default network monitoring revokes active LAN reads on loss. When using
a non-default network or disabling monitoring, call `cache.onNetworkChanged()`
on loss or replacement. Reauthorize the new network and reopen readers
under the original policy. Never carry old endpoints over to another LAN.

### Policy-bound multipart playback (0.14.0 source)

Pass the trusted inner FBL root and a `RawContentRef` for the manifest CAR
payload, including its outer piece metadata. The same policy applies to the
manifest, full verified leaves, and optional one-leaf lookahead. Run blocking
reads on a worker thread and reopen the session after a network change.

```kotlin
cache.openFblSession(rootCid, manifestContent, RetrievalPolicy.LocalOnly,
    gateways, prefetchInBackground = true).use { session ->
    val ciphertext = session.readAt(offset, count)
}
```

LAN bytes remain transient, so this overload does not signal installation
completion. `RemoteOnly` disables lookahead and leaf retention.

### Authenticated FEE playback (0.15.0 source)

Use a 32-byte content key for COSE Encrypt0, or a 32-byte key-encryption
key for Encrypt with an A256KW recipient. The AESWrap provider is required
for wrapped keys. The library uses AES/GCM/NoPadding for sealed chunks.
Opening verifies the first tag, including for empty plaintext. Reads are
plaintext-relative and return only after all touched chunks authenticate.

```kotlin
cache.openFeePlayback(content, key, RetrievalPolicy.LocalOnly, gateways).use { player ->
    val plaintext = player.readAt(offset, count)
}
cache.openFblFeePlayback(rootCid, manifestContent, key, RetrievalPolicy.LocalOnly,
    gateways, prefetchInBackground = true).use { player ->
    val plaintext = player.readAt(offset, count)
}
```

Keep the key local. Close the player when done and reopen network-dependent
players after a network change. RemoteOnly checks the provider again for
each sealed read. Neither reader stores plaintext or promotes LAN ranges
to installed CAR pieces.

### Maven dependency

For configured gateways, add the published dependency in your module's
`build.gradle.kts`. The discovery API above requires 0.13.0 or newer:
```kotlin
dependencies {
    implementation("io.github.haven-hvn:foc-cache:0.13.0")
}
```

`Application`:
```kotlin
val cache = FocCache(
    context,
    Config(
        cacheDir = File(cacheDir, "foc"),
        quotaBytes = 512L * 1024 * 1024,
        blockTtl = Duration.ofDays(30),
        maxParallelFetches = 3,
        hedgeDelay = Duration.ofMillis(200),
    )
)
```

`ViewModel`:
```kotlin
val bytes = cache.get(ref)                 // small pieces
val file = cache.file(ref)                 // large pieces: a local path, nothing in memory
cache.stream(ref).collect { chunk -> … }   // reads from disk in chunkSize chunks
cache.exists(ref.pieceCid)
viewModelScope.launch { cache.fetch(ref) }
```

### Check availability before paying for a key

`exists()` is local-only: it answers "do I have it", never "is it still pinned". If opening a
piece costs something expensive before the bytes arrive — a wallet signature, a key-derivation
canister call — gate that spend on `isAvailable(ref)`:

```kotlin
if (!cache.isAvailable(ref)) { /* no longer served; don't prompt for a signature */ }
val key = acquireKey(ref)
cache.stream(ref, decryptWith(key)).collect { … }
```

On a local hit it returns immediately. Otherwise it races the same candidate URLs, in the
same order and with the same first-2xx-wins rule as a real fetch, and closes the winning
response after its headers — no body is downloaded, nothing is cached, and no transform runs.
It is deliberately a GET decided on headers, not HEAD or a Range request, so the answer is
exactly "the fetch you are about to do would be served". A ref with no candidate endpoints
answers `false` without any network call. The check is point-in-time: a piece can still
vanish, or fail mid-body, before the fetch that follows it.

### Transform on store

Pass a `PieceTransform` to have the cache keep something other than the retrieved bytes — for
example decrypted content, so the key is only needed once:

```kotlin
val decrypt = PieceTransform { ref, input, output -> myCipher.decrypt(keyFor(ref), input, output) }
val file = cache.file(ref, decrypt)        // first call: fetch → decrypt → store; later calls: local
```

It runs once, when the piece first arrives, with both sides as streams. The result is stored under
the same PieceCID and returned by every later read. The cache doesn't record which transform made
the stored bytes, so use one transform per piece consistently. Integrity checks must run before the
transform, since the stored bytes no longer hash to the PieceCID.

### Self-sizing storage

```kotlin
Config(cacheDir = File(filesDir, "foc"), autoQuota = AutoQuota())  // ½ free + used, 0.5–16 GB
```

The quota is resolved once, when `FocCache` is built, and `cache.quotaBytes` reports it.

## Correspondence with logos-storage-nim

| Logos (nim)                                    | Here (Kotlin)                          |
|------------------------------------------------|-----------------------------------------|
| `NetworkStore.getBlock`                        | `NetworkStore.get`                      |
| `RepoStore` + LevelDB                          | `LocalStore` + filesystem + SQLite meta |
| `BlockExcEngine` (`/storage/blockexc/1.0.0`)   | `RemoteStore` (HTTP: SP `/piece`, FilBeam, SP `/ipfs`, discovered gateways) |
| `codexdht` (discv5) provider lookup            | `ProviderResolver` (Delegated Routing v1) |
| `Manifest` (0xCD01) + `StorageMerkleTree`      | PieceCID + optional UnixFS root         |
| `storage-quota`, `block-ttl`, `data-dir`       | `Config.quotaBytes`, `blockTtl`, `cacheDir` |
