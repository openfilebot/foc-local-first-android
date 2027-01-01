package cloud.filecoin.foc.cache

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext
import java.io.Closeable
import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * Public API. This is the class an app calls.
 *
 * Design mirrors the surface of `logos-storage-module`'s `StorageModuleImpl`
 * (`src/storage_module_plugin.h`): synchronous `exists`/`space`, coroutine-based
 * `get` / `stream` / `fetch` for asynchronous work, plus `remove` and [close].
 *
 * Thread-safety: every public method is safe to call from any thread /
 * coroutine dispatcher. Internal serialization is per-piece so concurrent
 * requests for different pieces run in parallel; concurrent requests for the
 * same piece attach to a single cache-owned transfer with priority promotion.
 */
class FocCache private constructor(
    val config: Config,
    private val local: LocalStore,
    private val remote: Retriever,
    private val rawNetwork: RawNetwork = RawNetwork(),
) : Closeable {

    private var connectivityMonitor: AutoCloseable? = null

    constructor(
        context: Context,
        config: Config,
        retriever: Retriever? = null,
    ) : this(
        config = config,
        local = LocalStore(context, config),
        remote = retriever ?: RemoteStore(config),
    ) {
        val app = context.applicationContext
        lanAllowed = { !needsLanPermission(app) }
        if (config.autoMonitorConnectivity) {
            connectivityMonitor = AndroidConnectivityMonitor.register(context, { rawNetwork.invalidate() }) {
                onNetworkChanged()
            }
        }
    }

    private val net = NetworkStore(local, remote, config)
    private var lanAllowed: () -> Boolean = { true }

    /** The application owns the permission prompt, not the cache or the Vault. */
    fun needsLanPermission(context: Context): Boolean =
        android.os.Build.VERSION.SDK_INT >= 37 && context.applicationInfo.targetSdkVersion >= 37 &&
            context.checkSelfPermission("android.permission.ACCESS_LOCAL_NETWORK") !=
                android.content.pm.PackageManager.PERMISSION_GRANTED

    private fun eligibleLink(
        connectivity: android.net.ConnectivityManager,
        network: android.net.Network,
        source: java.net.Inet4Address,
    ): Int {
        if (!lanAllowed()) throw SecurityException("ACCESS_LOCAL_NETWORK required for Vault")
        val caps = connectivity.getNetworkCapabilities(network) ?: throw java.io.IOException("lost LAN")
        if ((!caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) &&
                !caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET)) ||
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) ||
            caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)
        ) throw java.io.IOException("ineligible Vault network")
        return connectivity.getLinkProperties(network)?.linkAddresses?.firstOrNull {
            source.isSiteLocalAddress && it.address == source && it.prefixLength in 1..32
        }?.prefixLength ?: throw java.io.IOException("missing LAN source address")
    }

    /** Select a network for configured gateways without starting DNS-SD. */
    fun enableLanTransport(
        connectivity: android.net.ConnectivityManager,
        network: android.net.Network,
        source: java.net.Inet4Address,
    ) = bindVaultNetwork(connectivity, network, source, null)

    private fun bindVaultNetwork(
        connectivity: android.net.ConnectivityManager,
        network: android.net.Network,
        source: java.net.Inet4Address,
        discovery: VaultDiscovery?,
    ) {
        val epoch = rawNetwork.generation
        eligibleLink(connectivity, network, source)
        rawNetwork.enable(epoch, discovery) { socket, peer ->
            val prefix = eligibleLink(connectivity, network, source)
            if (!VaultHttp.onLink(source, prefix, peer)) throw java.io.IOException("off-link Vault")
            network.bindSocket(socket)
        }
    }

    /** Authorize a trusted Wi-Fi/Ethernet network, not a reusable private IP.
     * Call onNetworkChanged on loss or replacement and explicitly reauthorize. */
    fun enableLanDiscovery(
        connectivity: android.net.ConnectivityManager,
        network: android.net.Network,
        source: java.net.Inet4Address,
        discoveryMillis: Int,
        gatewayTimeoutMillis: Long,
    ) {
        bindVaultNetwork(connectivity, network, source, VaultDiscovery(source, discoveryMillis, gatewayTimeoutMillis) { socket, peer ->
            val prefix = eligibleLink(connectivity, network, source)
            if (peer != null && !VaultHttp.onLink(source, prefix, peer)) throw java.io.IOException("off-link Vault")
            network.bindSocket(socket)
        })
    }

    internal fun enableLoopbackDiscovery(source: java.net.Inet4Address, window: Int) {
        require(source.isLoopbackAddress)
        rawNetwork.enable(rawNetwork.generation, VaultDiscovery(source, window, 3000) { _, peer ->
            require(peer == null || peer.isLoopbackAddress)
        }) { _, peer ->
            require(peer.isLoopbackAddress)
        }
    }

    /** First-use recovery from a discovered Vault. No public fallback or unverified installation. */
    suspend fun recoverVaultPiece(piece: PieceRef, policy: RetrievalPolicy): File? =
        withContext(Dispatchers.IO) { recoverFromVault(piece, policy, rawNetwork, local) }

    /** Logical encrypted bytes, not piece bytes. Close the reader when playback ends. */
    fun openRawContent(
        content: RawContentRef,
        policy: RetrievalPolicy,
        gateways: List<LanGateway> = emptyList(),
    ): RawContentReader = RawContentReader(content, policy, gateways.toList(), local, remote, rawNetwork)

    private fun playbackScope(policy: RetrievalPolicy): () -> Unit {
        val epoch = rawNetwork.generation
        return {
            if (rawNetwork.closed || (policy != RetrievalPolicy.DeviceOnly && epoch != rawNetwork.generation)) {
                throw java.io.IOException("playback scope expired")
            }
        }
    }

    /** Authenticate FEE ciphertext from one raw block. No unscoped probes or fallback. */
    suspend fun openFeePlayback(
        content: RawContentRef,
        key: ByteArray,
        policy: RetrievalPolicy,
        gateways: List<LanGateway> = emptyList(),
    ): FeePlayback {
        val validate = playbackScope(policy)
        val reader = openRawContent(content, policy, gateways)
        return FeePlayback.open(reader.length, key, reader, validate) { offset, count ->
            if (policy == RetrievalPolicy.RemoteOnly) {
                openRawContent(content, policy).use { fresh ->
                    validate()
                    fresh.readAt(offset, count)
                }
            } else {
                reader.readAt(offset, count)
            }
        }
    }

    /** Authenticate FEE chunks across verified FBL leaves, even on partial seeks. */
    suspend fun openFblFeePlayback(
        rootCid: String,
        manifestContent: RawContentRef,
        key: ByteArray,
        policy: RetrievalPolicy,
        gateways: List<LanGateway> = emptyList(),
        prefetchInBackground: Boolean = false,
        maxLeafBytes: Int = DEFAULT_MAX_MANIFEST_BYTES.toInt(),
    ): FeePlayback {
        val validate = playbackScope(policy)
        val session = openFblSession(rootCid, manifestContent, policy, gateways, prefetchInBackground, maxLeafBytes)
        val size = try {
            session.size()
        } catch (e: Throwable) {
            session.close()
            throw e
        }
        return FeePlayback.open(size, key, session, validate) { offset, count ->
            session.readAt(offset, count)
        }
    }

    private val chunkSize: Int = config.chunkSize

    private class CachedManifestEntry(
        val fileLen: Long,
        val lastModified: Long,
        val rootCid: ByteArray?,
        val leaves: List<FblLeaf>?,
    )

    private val manifestMemo = ConcurrentHashMap<String, CachedManifestEntry>()

    /**
     * Pre-fill the on-chain SP-registry cache for the given [chains], best-effort, off the
     * calling thread. Intended for app start: it does no per-piece probing and never
     * throws — a failed warmup just means the first piece miss pays for the read, as today.
     */
    suspend fun warmupProviders(chains: List<FocChain>) = withContext(Dispatchers.IO) {
        (remote as? RemoteStore)?.warmup(chains)
    }

    /**
     * Local-first retrieval into memory. Returns cached bytes if fresh; otherwise fetches,
     * verifies against [PieceRef.pieceCid] (when [Config.verifyPieceCid] is enabled),
     * optionally transforms, stores locally, and returns the bytes.
     *
     * @param transform applied once when the piece arrives; see [PieceTransform].
     * @throws PieceVerificationException if [Config.verifyPieceCid] is true and the CID is
     *         malformed, unsupported, or retrieved bytes fail commitment verification.
     * @throws PieceUnavailableException on total network failure with an empty cache.
     */
    suspend fun get(ref: PieceRef, transform: PieceTransform? = null): ByteArray =
        withContext(Dispatchers.IO) {
            val m = net.materialize(ref, transform, TransferPriority.FOREGROUND)
            try {
                m.file.readBytes()
            } finally {
                m.release()
            }
        }

    /**
     * The piece as a local file, fetching (and verifying/transforming) it first on a miss.
     *
     * @throws QuotaExceededException if the piece is larger than the whole quota.
     * @throws PieceVerificationException if [Config.verifyPieceCid] is true and verification fails.
     * @throws PieceUnavailableException on total network failure with an empty cache.
     */
    suspend fun file(ref: PieceRef, transform: PieceTransform? = null): File {
        val m = net.materialize(ref, transform, TransferPriority.FOREGROUND)
        if (!m.cached) {
            m.release()
            throw QuotaExceededException("Piece ${ref.pieceCid} doesn't fit in the cache quota ($quotaBytes bytes)")
        }
        return m.file
    }

    /**
     * Streaming variant. Emits nothing until the piece is verified and on disk, then reads
     * the local file in [Config.chunkSize] chunks.
     */
    fun stream(ref: PieceRef, transform: PieceTransform? = null): Flow<ByteArray> = flow {
        val m = net.materialize(ref, transform, TransferPriority.FOREGROUND)
        try {
            m.file.inputStream().use { input ->
                val buf = ByteArray(chunkSize)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    emit(buf.copyOf(n))
                }
            }
        } finally {
            m.release()
        }
    }.flowOn(Dispatchers.IO)

    /**
     * Live streaming variant. Unlike [stream], which emits nothing until the piece is
     * verified and installed, this emits the piece's contiguous committed prefix while
     * the fanout transfer is still running: bytes arrive in order, in [Config.chunkSize]
     * chunks, starting as soon as the first bytes land.
     *
     * Emitted bytes have **not** yet passed whole-piece verification (that still gates
     * transfer completion inside the cache). If the transfer or its verification fails,
     * the flow fails with that error after whatever prefix was already emitted — callers
     * that authenticate what they consume (e.g. per-chunk AEAD) can safely use the
     * prefix; callers that cannot must buffer until completion instead. Cancelling the
     * collecting coroutine detaches this consumer; the underlying transfer continues
     * only while other consumers remain attached.
     */
    fun streamLive(ref: PieceRef): Flow<ByteArray> = flow {
        val live = net.openLive(ref)
        try {
            var readFile = live.file.await()
            var emitted = 0L
            val buffer = ByteArray(chunkSize)

            suspend fun drain(target: Long) {
                if (target <= emitted) return
                java.io.RandomAccessFile(readFile, "r").use { raf ->
                    raf.seek(emitted)
                    while (emitted < target) {
                        val want = minOf(buffer.size.toLong(), target - emitted).toInt()
                        val n = raf.read(buffer, 0, want)
                        if (n <= 0) break
                        emit(buffer.copyOf(n))
                        emitted += n
                    }
                }
            }

            while (!live.done.isCompleted) {
                drain(live.control.contiguousPrefixBytes)
                kotlinx.coroutines.delay(LIVE_POLL_MS)
            }
            // Throws the transfer's failure (including verification) if it failed.
            val installed = live.done.await()
            try {
                readFile = installed.file
                drain(readFile.length())
            } finally {
                installed.release()
            }
        } finally {
            live.close()
        }
    }.flowOn(Dispatchers.IO)

    /**
     * Opens a random-access [SeekablePiece] handle over [ref] for progressive media playback
     * and seeking (e.g. Media3 `Mp4Extractor` reading a trailing `moov` box or user scrubbing).
     *
     *  - On a local cache hit, [SeekablePiece.readAt] serves directly from the cached file
     *    with zero network I/O.
     *  - On a cache miss, attaches to (or starts) [ref]'s shared [TransferPriority.FOREGROUND]
     *    transfer: multi-provider [ExtentCoordinator] striping prioritizes the exact Fr32 logical
     *    blocks requested by [SeekablePiece.readAt] while continuing sequential prefetch ahead of
     *    the read cursor, then verifies the full `PieceCIDv2` Merkle root and installs the piece
     *    into the local cache upon completion.
     *  - Calling [SeekablePiece.close] detaches this handle; if other consumers (or another
     *    [SeekablePiece]) remain attached, the underlying transfer continues uninterrupted.
     */
    fun openSeekable(ref: PieceRef): SeekablePiece =
        SeekablePiece(net.openLive(ref, TransferPriority.FOREGROUND))

    /**
     * Opens an [FblReader] over a file stored as many pieces under one FBL
     * root CID (see [Fbl] / `fbl-v1`), resolving everything through this
     * cache:
     *
     *  1. [manifestRef] — the piece holding the FBL manifest CAR — is
     *     fetched local-first and unwrapped ([CarV1.unwrapPayload]).
     *  2. The manifest's piece-index block rebuilds the ordered leaf→piece
     *     list ([FblManifest.leafPiecesFromManifest]). No index block means
     *     the piece is not an FBL manifest: [FblInvalidNodeException] is
     *     thrown and the caller keeps its legacy single-piece path. The
     *     index block is the proof, never the root CID's codec alone —
     *     [FblCids.isFblRootCandidate] is only a pre-filter for deciding
     *     whether this call is worth making.
     *  3. The returned reader serves intermediate nodes from the manifest
     *     in memory and leaf blocks by fetching each leaf's piece
     *     local-first (`PieceRef(pieceCid, 0, emptyList())`, inheriting
     *     [manifestRef]'s chain/CDN settings; providers resolve from the
     *     PieceCID alone) and unwrapping its single-block CAR.
     *
     * [FblReader.readAt] is blocking; call it off the main thread. Declared
     * lengths are verified per leaf on read and must never drive quota or
     * billing (FBL spec: length is not secure).
     *
     * @throws FblInvalidNodeException if the fetched piece is not an FBL manifest.
     */
    suspend fun openFbl(rootCid: ByteArray, manifestRef: PieceRef): FblReader =
        createFblSession(
            rootCid = rootCid,
            manifestRef = manifestRef,
            pinInLocalStore = false,
            prefetchInBackground = false,
        ).reader

    /** String-CID form of [openFbl]; [rootCid] is a base32 CIDv1 (`baf…`). */
    suspend fun openFbl(rootCid: String, manifestRef: PieceRef): FblReader =
        openFbl(FblCids.decode(rootCid), manifestRef)

    /**
     * Opens a lifecycle-managed [FblSession] over an FBL manifest piece:
     *  - pins the manifest and its leaf pieces in [LocalStore] while open so active playback
     *    does not evict its own manifest or opening leaves when the file fits in [quotaBytes];
     *  - caches up to 2 unwrapped leaf payloads in memory and unwraps CAR leaves from disk in
     *    a single allocation, verifying each leaf's raw SHA-256 CID digest;
     *  - optionally prefetches remaining leaves in the background from the read cursor and
     *    fires [FblSession.onVerifiedComplete] once every leaf resides on disk.
     *
     * @throws FblInvalidNodeException if [manifestRef] is not an FBL manifest.
     */
    suspend fun openFblSession(
        rootCid: ByteArray,
        manifestRef: PieceRef,
        prefetchInBackground: Boolean = true,
    ): FblSession = createFblSession(
        rootCid = rootCid,
        manifestRef = manifestRef,
        pinInLocalStore = true,
        prefetchInBackground = prefetchInBackground,
    )

    /** String-CID form of [openFblSession]; [rootCid] is a base32 CIDv1 (`baf…`). */
    suspend fun openFblSession(
        rootCid: String,
        manifestRef: PieceRef,
        prefetchInBackground: Boolean = true,
    ): FblSession = openFblSession(FblCids.decode(rootCid), manifestRef, prefetchInBackground)

    /**
     * Probes [manifestRef] and opens an [FblSession] if it is an FBL manifest within
     * [maxManifestBytes], or returns `null` for legacy non-manifest pieces without
     * downloading multi-megabyte non-manifest pieces whole.
     *
     * Reads the FBL root CID directly from the unwrapped manifest CAR header, so records
     * carrying only the manifest `pieceCid` (e.g. gated records) need no separate root field.
     */
    suspend fun openFblSessionOrNull(
        manifestRef: PieceRef,
        maxManifestBytes: Long = DEFAULT_MAX_MANIFEST_BYTES,
        prefetchInBackground: Boolean = true,
    ): FblSession? = withContext(Dispatchers.IO) {
        local.peekFile(manifestRef.pieceCid)?.let { cached ->
            if (cached.length() !in 1..maxManifestBytes) return@withContext null
            val entry = inspectCachedManifest(manifestRef.pieceCid, maxManifestBytes)
                ?: return@withContext null
            val root = entry.rootCid ?: return@withContext null
            if (entry.leaves == null) return@withContext null
            return@withContext try {
                createFblSession(
                    rootCid = root,
                    manifestRef = manifestRef,
                    pinInLocalStore = true,
                    prefetchInBackground = prefetchInBackground,
                )
            } catch (_: FblException) {
                null
            } catch (_: CarException) {
                null
            }
        }

        val seekable = openSeekable(manifestRef)
        try {
            val total = seekable.awaitTotalBytes()
            if (total !in 1..maxManifestBytes) return@withContext null
            val head = seekable.readAt(0, minOf(total, MANIFEST_PREFIX_PROBE_BYTES.toLong()).toInt())
            if (!CarV1.isFblManifestCandidatePrefix(head)) return@withContext null
            try {
                createFblSession(
                    rootCid = null,
                    manifestRef = manifestRef,
                    pinInLocalStore = true,
                    prefetchInBackground = prefetchInBackground,
                )
            } catch (_: FblException) {
                null
            } catch (_: CarException) {
                null
            }
        } finally {
            seekable.close()
        }
    }

    /**
     * Coroutine-cancellable sequential stream over an FBL file's stored bytes (concatenated
     * verified leaf payloads) in [Config.chunkSize] chunks, reading and unwrapping each leaf
     * at most once without `runBlocking`.
     */
    fun streamFbl(manifestRef: PieceRef, rootCid: ByteArray? = null): Flow<ByteArray> = flow {
        val session = createFblSession(
            rootCid = rootCid,
            manifestRef = manifestRef,
            pinInLocalStore = true,
            prefetchInBackground = false,
        )
        try {
            val leaves = session.orderedLeaves
            if (leaves.size == 1 && leaves[0].length <= 0L) {
                session.preloadLeafSuspending(leaves[0])
            }
            val total = session.size()
            var offset = 0L
            var leafCursor = 0L
            for (leaf in leaves) {
                val payload = session.preloadLeafSuspending(leaf)
                val leafEnd = minOf(total, leafCursor + payload.size.toLong())
                while (offset < leafEnd) {
                    val step = minOf(chunkSize.toLong(), leafEnd - offset).toInt()
                    if (step <= 0) break
                    emit(session.readAt(offset, step))
                    offset += step
                }
                leafCursor = leafEnd
            }
            while (offset < total) {
                val step = minOf(chunkSize.toLong(), total - offset).toInt()
                if (step <= 0) break
                emit(session.readAt(offset, step))
                offset += step
            }
        } finally {
            session.close()
        }
    }.flowOn(Dispatchers.IO)

    /**
     * Local-only FBL residency for [pieceCid], or `null` when [pieceCid] is not cached
     * locally or is not an FBL manifest. Never hits the network and never mutates LRU order.
     */
    fun fblResidency(pieceCid: String): FblResidency? {
        val leaves = inspectCachedManifest(pieceCid)?.leaves ?: return null
        var present = 0
        for (leaf in leaves) {
            if (local.hasBlock(leaf.pieceCid)) present++
        }
        return when (present) {
            0 -> FblResidency.MANIFEST_ONLY
            leaves.size -> FblResidency.COMPLETE
            else -> FblResidency.PARTIAL
        }
    }

    /**
     * True iff [pieceCid] is fully resident on disk:
     *  - for a legacy single-piece item: the piece itself is present and unexpired;
     *  - for an FBL manifest piece: the manifest AND every leaf piece in its index are
     *    present and unexpired ([FblResidency.COMPLETE]).
     */
    fun hasCompleteContent(pieceCid: String): Boolean {
        if (!local.hasBlock(pieceCid)) return false
        return when (fblResidency(pieceCid)) {
            null, FblResidency.COMPLETE -> true
            FblResidency.PARTIAL, FblResidency.MANIFEST_ONLY -> false
        }
    }

    /**
     * Declared stored-byte total from a locally cached FBL manifest, or `null` if [pieceCid]
     * is not cached or is not an FBL manifest. Hint only (UI progress reporting); never use
     * for quota, billing, or piece-size verification.
     */
    fun declaredFblSize(pieceCid: String): Long? =
        inspectCachedManifest(pieceCid)?.leaves?.sumOf { it.length }?.takeIf { it > 0L }

    /** Offline-friendly single-piece existence check; touches only the local metadata + fs. */
    fun exists(pieceCid: String): Boolean = net.exists(pieceCid)

    /**
     * Whether this piece (and, for a locally cached FBL manifest, its missing leaf content)
     * can be served right now — locally, or by any remote candidate the fetch path would try.
     */
    suspend fun isAvailable(ref: PieceRef): Boolean {
        if (!local.hasBlock(ref.pieceCid)) {
            return net.isAvailable(ref)
        }
        val leaves = inspectCachedManifest(ref.pieceCid)?.leaves ?: return true
        val missing = leaves.filter { !local.hasBlock(it.pieceCid) }
        if (missing.isEmpty()) return true
        // Every absent leaf must be servable — probing only the first would
        // report available while a later leaf is gone from every provider.
        return coroutineScope {
            missing.map { leaf ->
                async(Dispatchers.IO) {
                    net.isAvailable(
                        PieceRef(
                            pieceCid = leaf.pieceCid,
                            size = 0,
                            providerServiceUrls = ref.providerServiceUrls,
                            walletAddress = ref.walletAddress,
                            cdnEnabled = ref.cdnEnabled,
                            chain = ref.chain,
                            trustlessGateways = ref.trustlessGateways,
                        ),
                    )
                }
            }.awaitAll().all { it }
        }
    }

    /**
     * Background prefetch of [ref] into the local cache at [TransferPriority.BACKGROUND].
     * Automatically promoted to [TransferPriority.FOREGROUND] if an interactive caller attaches.
     * When [ref] is an FBL manifest (and [transform] is null), also prefetches its leaf pieces
     * while they fit within [quotaBytes].
     */
    suspend fun fetch(ref: PieceRef, transform: PieceTransform? = null) {
        val m = net.materialize(ref, transform, TransferPriority.BACKGROUND)
        val manifestCached = m.cached
        m.release()
        if (transform != null || !manifestCached) return

        val leaves = inspectCachedManifest(ref.pieceCid)?.leaves ?: return
        val pin = local.pinSession(ref.pieceCid, leaves.map { it.pieceCid })
        try {
            val resident = HashSet<Int>(leaves.size)
            for (i in leaves.indices) {
                if (local.hasBlock(leaves[i].pieceCid)) resident += i
            }
            for (i in leaves.indices) {
                if (i in resident) continue
                if (resident.any { prev -> !local.hasBlock(leaves[prev].pieceCid) }) break
                val leaf = leaves[i]
                val leafRef = PieceRef(
                    pieceCid = leaf.pieceCid,
                    size = 0,
                    providerServiceUrls = ref.providerServiceUrls,
                    walletAddress = ref.walletAddress,
                    cdnEnabled = ref.cdnEnabled,
                    chain = ref.chain,
                    trustlessGateways = ref.trustlessGateways,
                )
                val lm = net.materialize(leafRef, null, TransferPriority.BACKGROUND)
                val leafWasCached = lm.cached
                try {
                    if (!leafWasCached) break
                    val unwrapped = CarV1.unwrapPayload(lm.file)
                    verifyRawLeafSha256(leaf.cid, unwrapped, leaf.pieceCid)
                } finally {
                    lm.release()
                }
                local.touchIfPresent(ref.pieceCid)
                resident += i
            }
        } finally {
            pin.close()
        }
    }

    /**
     * Drop [pieceCid] from local cache (returns true if it was present).
     *
     * When [pieceCid] is a locally cached FBL manifest, its indexed leaf pieces are also
     * removed from the local cache (skipping any leaf piece currently referenced by an
     * active session on another manifest) so removing a multi-part download actually frees
     * its leaf storage rather than orphaning gigabytes until LRU eviction.
     */
    fun remove(pieceCid: String): Boolean {
        val leaves = inspectCachedManifest(pieceCid)?.leaves
        manifestMemo.remove(pieceCid)
        val removedManifest = net.remove(pieceCid)
        if (leaves != null) {
            val sharedWithOtherCachedManifests = HashSet<String>()
            local.forEachCachedCid { otherCid ->
                if (otherCid != pieceCid) {
                    inspectCachedManifest(otherCid)?.leaves?.forEach { sharedWithOtherCachedManifests += it.pieceCid }
                }
            }
            for (leaf in leaves) {
                if (leaf.pieceCid != pieceCid && leaf.pieceCid !in sharedWithOtherCachedManifests) {
                    net.remove(leaf.pieceCid)
                }
            }
        }
        return removedManifest
    }

    /**
     * Every currently cached piece CID (manifests and leaf pieces included), without
     * touching LRU order. Pair with [remove] to evict selectively, or [clear] to wipe all.
     */
    fun cachedPieceCids(): List<String> {
        val out = ArrayList<String>()
        local.forEachCachedCid { out += it }
        return out
    }

    /**
     * Wipe every cached piece; leaves the metadata schema intact. In-flight transfers are
     * not cancelled — one completing afterwards will install its piece again.
     */
    fun clear() {
        manifestMemo.clear()
        local.clear()
    }

    /** The quota in force — [Config.quotaBytes], or the value [Config.autoQuota] resolved to. */
    val quotaBytes: Long get() = local.quotaBytes

    /** Quota / usage summary. */
    fun space(): SpaceInfo = net.space()

    /** Unregister automatic connectivity monitoring (if active) and cancel cache-owned transfers. */
    override fun close() {
        rawNetwork.invalidate(closing = true)
        runCatching { connectivityMonitor?.close() }
        net.close()
    }

    /**
     * Notify the cache that network connectivity changed (e.g. Wi-Fi <-> Cellular).
     *
     * Invoked automatically via [android.net.ConnectivityManager] when [Config.autoMonitorConnectivity]
     * is enabled (default). Resets transient per-endpoint RTT, goodput, and timeout backoffs
     * (preserving solo-corruption probation), evicts stale idle HTTP sockets, and clears
     * negative empty provider-resolution cache entries.
     */
    fun onNetworkChanged() {
        rawNetwork.invalidate()
        (remote as? RemoteStore)?.onNetworkChanged()
    }

    /**
     * Policy-bound multipart ciphertext. The outer raw CID authenticates the
     * manifest CAR (including its piece index); rootCid identifies the inner
     * DAG. A session never treats transient LAN bytes as installed pieces.
     */
    suspend fun openFblSession(
        rootCid: String,
        manifestContent: RawContentRef,
        policy: RetrievalPolicy,
        gateways: List<LanGateway> = emptyList(),
        prefetchInBackground: Boolean = false,
        maxLeafBytes: Int = DEFAULT_MAX_MANIFEST_BYTES.toInt(),
    ): FblSession = withContext(Dispatchers.IO) {
        val ref = requireNotNull(manifestContent.carPiece) { "missing manifest piece metadata" }
        require(manifestContent.logicalSize in 1..DEFAULT_MAX_MANIFEST_BYTES && maxLeafBytes > 0)
        val root = FblCids.decode(rootCid)
        val validateScope = playbackScope(policy)
        val endpoints = gateways.toList()
        suspend fun block(content: RawContentRef): ByteArray {
            return openRawContent(content, policy, endpoints).use { reader ->
                validateScope()
                reader.readAt(0, content.logicalSize.toInt()).also { validateScope() }
            }
        }
        val manifest = CarV1.parse(block(manifestContent))
        if (manifest.roots.size != 1 || !manifest.root.contentEquals(root)) {
            throw FblInvalidNodeException("wrong FBL manifest root")
        }
        for ((cid, data) in manifest.blocks) {
            val digest = MessageDigest.getInstance("SHA-256").digest(data).toHexKey()
            if (cid != "01711220$digest" && cid != "01551220$digest") {
                throw FblInvalidNodeException("invalid FBL manifest block digest")
            }
        }
        val leaves = FblManifest.leafPiecesFromManifest(root, manifest.blocks)
            ?: throw FblInvalidNodeException("missing or inconsistent FBL leaf index")
        for (leaf in leaves) {
            if (leaf.length !in 1L..maxLeafBytes.toLong()) {
                throw FblLengthMismatchException("invalid or oversized FBL leaf")
            }
        }
        FblSession(root, ref, manifest, leaves, local, net, pinInLocalStore = false,
            prefetchInBackground = prefetchInBackground && policy != RetrievalPolicy.RemoteOnly,
            retainLeaves = policy != RetrievalPolicy.RemoteOnly,
            validateScope = validateScope,
            rawLeaf = { leaf, piece ->
                block(RawContentRef(FblCids.encode(leaf.cid), leaf.length, piece))
            })
    }

    private suspend fun createFblSession(
        rootCid: ByteArray?,
        manifestRef: PieceRef,
        pinInLocalStore: Boolean,
        prefetchInBackground: Boolean,
    ): FblSession = withContext(Dispatchers.IO) {
        val m = net.materialize(manifestRef, null, TransferPriority.FOREGROUND)
        val manifestBytes = try {
            CarV1.unwrapPayload(m.file)
        } finally {
            m.release()
        }
        val manifest = CarV1.parse(manifestBytes)
        val effectiveRoot = rootCid ?: manifest.root
        val leaves = FblManifest.leafPiecesFromManifest(effectiveRoot, manifest.blocks)
            ?: throw FblInvalidNodeException(
                "piece ${manifestRef.pieceCid} is not an FBL manifest " +
                    "(no ${FblManifest.INDEX_MARKER} index block)",
            )
        FblSession(
            rootCid = effectiveRoot,
            manifestRef = manifestRef,
            manifest = manifest,
            orderedLeaves = leaves,
            local = local,
            net = net,
            pinInLocalStore = pinInLocalStore,
            prefetchInBackground = prefetchInBackground,
        )
    }

    private fun inspectCachedManifest(
        pieceCid: String,
        maxManifestBytes: Long = DEFAULT_MAX_MANIFEST_BYTES,
    ): CachedManifestEntry? {
        val file = local.peekFile(pieceCid) ?: run {
            manifestMemo.remove(pieceCid)
            return null
        }
        val len = file.length()
        if (len <= 0L || len > maxManifestBytes) return null
        val mtime = file.lastModified()
        manifestMemo[pieceCid]?.takeIf { it.fileLen == len && it.lastModified == mtime }
            ?.let { return it }

        val entry = try {
            val headLen = minOf(len, MANIFEST_PREFIX_PROBE_BYTES.toLong()).toInt()
            val head = ByteArray(headLen)
            RandomAccessFile(file, "r").use { raf -> raf.readFully(head) }
            if (!CarV1.isFblManifestCandidatePrefix(head)) {
                CachedManifestEntry(len, mtime, null, null)
            } else {
                val car = CarV1.parse(CarV1.unwrapPayload(file))
                val leaves = FblManifest.leafPiecesFromManifest(car.root, car.blocks)
                if (leaves != null) {
                    CachedManifestEntry(len, mtime, car.root.copyOf(), leaves)
                } else {
                    CachedManifestEntry(len, mtime, null, null)
                }
            }
        } catch (_: Exception) {
            CachedManifestEntry(len, mtime, null, null)
        }

        if (manifestMemo.size >= MAX_MANIFEST_MEMO_ENTRIES) {
            manifestMemo.clear()
        }
        manifestMemo[pieceCid] = entry
        return entry
    }

    private fun verifyRawLeafSha256(cid: ByteArray, payload: ByteArray, pieceCid: String) {
        if (cid.size < 32) throw FblInvalidNodeException("malformed FBL leaf CID")
        val actual = MessageDigest.getInstance("SHA-256").digest(payload)
        val off = cid.size - 32
        for (i in 0 until 32) {
            if (actual[i] != cid[off + i]) {
                local.remove(pieceCid)
                throw FblInvalidNodeException(
                    "FBL leaf ${FblCids.encode(cid)} failed SHA-256 integrity check",
                )
            }
        }
    }

    internal companion object {
        /** Poll interval for [streamLive] prefix growth; transfer progress itself is event-driven. */
        const val LIVE_POLL_MS = 20L
        const val DEFAULT_MAX_MANIFEST_BYTES = 16L * 1024 * 1024
        private const val MANIFEST_PREFIX_PROBE_BYTES = 4096
        private const val MAX_MANIFEST_MEMO_ENTRIES = 512

        /**
         * Host-JVM test factory backed by [InMemoryPieceMetaStore] so [FocCache] orchestration
         * can be tested without an Android SQLite runtime.
         */
        fun forJvmTest(config: Config, retriever: Retriever? = null, allowLoopback: Boolean = true): FocCache = FocCache(
            config = config,
            local = LocalStore(config, InMemoryPieceMetaStore()),
            remote = retriever ?: RemoteStore(config),
            rawNetwork = RawNetwork(allowLoopback),
        )
    }
}
