package cloud.filecoin.foc.cache

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.Closeable
import java.io.File
import java.io.InterruptedIOException
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local-cache residency of an FBL manifest and its referenced leaf pieces.
 * Computed purely from local disk + SQLite metadata without network I/O or LRU mutation.
 */
enum class FblResidency {
    /** The manifest piece is cached locally, but 0 of its leaf pieces are present. */
    MANIFEST_ONLY,

    /** The manifest piece and at least 1 (but not all) of its leaf pieces are present locally. */
    PARTIAL,

    /** The manifest piece and every leaf piece in its piece index are present locally. */
    COMPLETE,
}

/**
 * Lifecycle-managed handle over a multi-piece FBL file opened via [FocCache.openFblSession].
 *
 * Improvements over a bare stateless [FblReader]:
 *  1. **2-leaf MRU unwrapped payload cache + single-allocation [CarV1.unwrapPayload]**:
 *     sequential chunk consumers (e.g. 32 x 260 KiB FEE chunks per 8.32 MiB leaf, or 1 MiB
 *     staging reads straddling leaf boundaries) unwrap each leaf once from disk instead of
 *     re-reading and triple-allocating 8.32 MiB on every sub-range read.
 *  2. **Per-leaf SHA-256 CID verification**: every unwrapped leaf is verified against its raw
 *     CIDv1 SHA-256 digest in the FBL tree before bytes are served or cached.
 *  3. **Active-session LRU protection**: pins the manifest (primary) and leaf pieces (secondary)
 *     in [LocalStore] while open so playing a large FBL file that fits in [FocCache.quotaBytes]
 *     never evicts its own manifest or early leaves.
 *  4. **Interrupt-safe shared downloads**: thread interrupts on [readAt] (e.g. ExoPlayer seeks)
 *     throw [InterruptedIOException] with the thread's interrupt flag restored while the
 *     session-scoped leaf download finishes installing into [LocalStore].
 *  5. **Demand-aware background leaf prefetch + [onVerifiedComplete]**: prefetches remaining
 *     leaves from the current read cursor (wrapping around to fill skipped leaves, stopping
 *     automatically if the file exceeds total cache quota) and notifies listeners once the
 *     manifest and every leaf piece reside on disk simultaneously.
 */
class FblSession internal constructor(
    rootCid: ByteArray,
    val manifestRef: PieceRef,
    private val manifest: CarV1.CarFile,
    internal val orderedLeaves: List<FblLeaf>,
    private val local: LocalStore,
    private val net: NetworkStore,
    pinInLocalStore: Boolean = true,
    prefetchInBackground: Boolean = true,
    private val rawLeaf: (suspend (FblLeaf, PieceRef) -> ByteArray)? = null,
    private val retainLeaves: Boolean = true,
    private val validateScope: (() -> Unit)? = null,
) : Closeable {

    private val rootBytes: ByteArray = rootCid.copyOf()

    /** Base-level piece CID of the FBL manifest CAR. */
    val manifestPieceCid: String get() = manifestRef.pieceCid

    /** Ordered leaf PieceCIDs from the manifest's `haven_fbl_piece_index`. */
    val leafPieceCids: List<String> = orderedLeaves.map { it.pieceCid }

    private val byCid: Map<String, FblLeaf> = HashMap<String, FblLeaf>(orderedLeaves.size).apply {
        for (leaf in orderedLeaves) put(leaf.cid.toHexKey(), leaf)
    }

    private val leafEndOffsets: LongArray = LongArray(orderedLeaves.size).also { ends ->
        var acc = 0L
        for (i in orderedLeaves.indices) {
            acc += orderedLeaves[i].length.coerceAtLeast(0L)
            ends[i] = acc
        }
    }

    private val closed = AtomicBoolean(false)
    private val completionFired = AtomicBoolean(false)

    @Volatile
    private var demandLeafIndex: Int = 0

    private val leafCacheLock = Any()
    private val leafCache = object : LinkedHashMap<String, ByteArray>(4, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, ByteArray>?): Boolean =
            size > MAX_CACHED_LEAVES
    }

    private val sessionScope: CoroutineScope? =
        if (pinInLocalStore || prefetchInBackground || rawLeaf != null) {
            CoroutineScope(SupervisorJob() + Dispatchers.IO)
        } else {
            null
        }

    private val inflightLock = Any()
    private val inflightLeaves = HashMap<String, Deferred<ByteArray>>()

    private val listenersLock = Any()
    private val listeners = ArrayList<() -> Unit>()

    private val pinHandle: AutoCloseable? = if (pinInLocalStore) {
        local.touchIfPresent(manifestRef.pieceCid)
        for (leaf in orderedLeaves) {
            local.touchIfPresent(leaf.pieceCid)
        }
        local.pinSession(manifestRef.pieceCid, leafPieceCids)
    } else {
        null
    }

    private var prefetchJob: Job? = null
    private val lookAhead = rawLeaf != null && prefetchInBackground

    /** Underlying verified [FblReader] backed by this session's MRU leaf cache and [FocCache]. */
    val reader: FblReader = FblReader(rootBytes) { cid ->
        manifest.block(cid) ?: loadLeafBlocking(cid)
    }

    /** True iff the manifest and every leaf piece in [leafPieceCids] are currently stored on disk. */
    val isComplete: Boolean
        get() = areAllPiecesResident()

    init {
        checkAndNotifyCompletion()
        if (rawLeaf == null && prefetchInBackground && !completionFired.get() && sessionScope != null) {
            prefetchJob = sessionScope.launch {
                runBackgroundPrefetch()
            }
        }
    }

    /** Declared total byte size of the FBL tree (verified per leaf on read). */
    fun size(): Long = reader.size()

    /** Hints the background prefetcher to prioritize leaves starting at byte [offset]. */
    fun notifyReadOffset(offset: Long) {
        if (offset < 0L || leafEndOffsets.isEmpty()) return
        for (i in leafEndOffsets.indices) {
            if (offset < leafEndOffsets[i]) {
                demandLeafIndex = i
                return
            }
        }
        demandLeafIndex = leafEndOffsets.lastIndex
    }

    /** Blocking positional read of `[offset, offset + length)` across the FBL tree. */
    fun readAt(offset: Long, length: Int): ByteArray {
        ensureOpen()
        notifyReadOffset(offset)
        val result = reader.readAt(offset, length)
        if (lookAhead && length > 0) {
            notifyReadOffset(offset + length - 1)
            val next = orderedLeaves.getOrNull(demandLeafIndex + 1)
            if (next != null && prefetchJob?.isActive != true) {
                prefetchJob = sessionScope?.launch {
                    try {
                        preloadLeafSuspending(next)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        // Retry on demand under the same policy.
                    }
                }
            }
        }
        return result
    }

    /**
     * Invokes [listener] (at most once) when the manifest and every leaf piece reside
     * verified in [LocalStore] simultaneously. Invokes immediately if already complete.
     */
    fun onVerifiedComplete(listener: () -> Unit): AutoCloseable {
        checkAndNotifyCompletion()
        var invokeNow = false
        synchronized(listenersLock) {
            if (closed.get()) return AutoCloseable {}
            if (completionFired.get() && areAllPiecesResident()) {
                invokeNow = true
            } else {
                listeners += listener
            }
        }
        if (invokeNow) {
            listener()
            return AutoCloseable {}
        }
        return AutoCloseable {
            synchronized(listenersLock) {
                listeners.remove(listener)
            }
        }
    }

    /**
     * Suspending leaf preload used by [FocCache.streamFbl]: materializes, unwraps, SHA-256
     * verifies, and inserts [leaf] into the MRU cache without `runBlocking`, so sequential
     * coroutine flows remain 100% cancellable and subsequent [readAt] calls over [leaf] hit RAM.
     */
    internal suspend fun preloadLeafSuspending(leaf: FblLeaf): ByteArray {
        ensureOpenCoroutine()
        val hexKey = leaf.cid.toHexKey()
        synchronized(leafCacheLock) { leafCache[hexKey] }?.let { return it }
        if (rawLeaf != null) {
            return getOrStartLeafDownload(requireNotNull(sessionScope), hexKey, leaf).await()
        }

        local.file(leaf.pieceCid)?.let { cachedFile ->
            val payload = unwrapAndVerifyLeaf(leaf, cachedFile, cacheInMemory = true)
            checkAndNotifyCompletion()
            return payload
        }

        val scope = sessionScope
        if (scope != null) {
            val deferred = getOrStartLeafDownload(scope, hexKey, leaf)
            return deferred.await()
        }

        val m = net.materialize(leafRefFor(leaf), null, TransferPriority.FOREGROUND)
        val payload = try {
            unwrapAndVerifyLeaf(leaf, m.file, cacheInMemory = true)
        } finally {
            m.release()
        }
        checkAndNotifyCompletion()
        return payload
    }

    private fun loadLeafBlocking(cid: ByteArray): ByteArray {
        ensureOpen()
        val hexKey = cid.toHexKey()
        synchronized(leafCacheLock) { leafCache[hexKey] }?.let { return it }

        val leaf = byCid[hexKey]
            ?: throw FblInvalidNodeException(
                "no piece known for FBL block ${FblCids.encode(cid)}",
            )
        if (rawLeaf != null) {
            val pending = getOrStartLeafDownload(requireNotNull(sessionScope), hexKey, leaf)
            return runBlocking { pending.await() }
        }

        // Local cache hit: unwrap directly on caller thread with zero coroutine / runBlocking hop.
        local.file(leaf.pieceCid)?.let { cachedFile ->
            val payload = unwrapAndVerifyLeaf(leaf, cachedFile, cacheInMemory = true)
            checkAndNotifyCompletion()
            return payload
        }

        val scope = sessionScope
        return if (scope != null) {
            val deferred = getOrStartLeafDownload(scope, hexKey, leaf)
            runBlocking { deferred.await() }
        } else {
            runBlocking {
                val m = net.materialize(leafRefFor(leaf), null, TransferPriority.FOREGROUND)
                try {
                    unwrapAndVerifyLeaf(leaf, m.file, cacheInMemory = true)
                } finally {
                    m.release()
                }
            }.also { checkAndNotifyCompletion() }
        }
    }

    private fun getOrStartLeafDownload(
        scope: CoroutineScope,
        hexKey: String,
        leaf: FblLeaf,
    ): Deferred<ByteArray> {
        val created: Deferred<ByteArray>
        synchronized(inflightLock) {
            ensureOpen()
            inflightLeaves[hexKey]?.takeIf { !it.isCancelled }?.let { return it }
            var selfRef: Deferred<ByteArray>? = null
            val job = scope.async(start = CoroutineStart.LAZY) {
                try {
                    if (rawLeaf != null) {
                        // The raw reader verifies the entire leaf against its CID.
                        // Never materialize through the unscoped piece downloader.
                        val bytes = rawLeaf.invoke(leaf, leafRefFor(leaf))
                        synchronized(leafCacheLock) {
                            if (retainLeaves && !closed.get()) leafCache[hexKey] = bytes
                        }
                        return@async bytes
                    }
                    // Foreground materialize automatically promotes any in-flight background
                    // prefetch for the same pieceCid inside NetworkStore.
                    val m = net.materialize(leafRefFor(leaf), null, TransferPriority.FOREGROUND)
                    val payload = try {
                        unwrapAndVerifyLeaf(leaf, m.file, cacheInMemory = true)
                    } finally {
                        m.release()
                    }
                    local.touchIfPresent(manifestRef.pieceCid)
                    checkAndNotifyCompletion()
                    payload
                } finally {
                    synchronized(inflightLock) {
                        val me = selfRef
                        if (me != null && inflightLeaves[hexKey] === me) {
                            inflightLeaves.remove(hexKey)
                        } else if (me == null) {
                            inflightLeaves.remove(hexKey)
                        }
                    }
                }
            }
            selfRef = job
            inflightLeaves[hexKey] = job
            created = job
        }
        created.start()
        return created
    }

    private suspend fun runBackgroundPrefetch() {
        val residentInSession = HashSet<Int>(orderedLeaves.size)
        for (i in orderedLeaves.indices) {
            if (local.hasBlock(orderedLeaves[i].pieceCid)) {
                residentInSession += i
            }
        }

        while (sessionScope?.isActive == true && !closed.get()) {
            // If LocalStore had to evict a leaf that was already resident in this session,
            // the FBL file exceeds total cache quota: stop background wrap-around so we never
            // loop evicting and re-downloading leaves.
            if (residentInSession.any { idx -> !local.hasBlock(orderedLeaves[idx].pieceCid) }) {
                return
            }

            val anchor = demandLeafIndex.coerceIn(0, (orderedLeaves.size - 1).coerceAtLeast(0))
            val nextIdx = findNextMissingLeafIndex(anchor)
            if (nextIdx < 0) {
                checkAndNotifyCompletion()
                return
            }

            val leaf = orderedLeaves[nextIdx]
            val m = try {
                net.materialize(leafRefFor(leaf), null, TransferPriority.BACKGROUND)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                // Stop background prefetch on network error; foreground readAt retries on demand.
                return
            }

            val wasCached = m.cached
            try {
                if (!wasCached) {
                    // Piece exceeded total cache quota and could not be installed.
                    return
                }
                // Verify raw leaf SHA-256 commitment on disk without polluting foreground leafCache.
                unwrapAndVerifyLeaf(leaf, m.file, cacheInMemory = false)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                return
            } finally {
                m.release()
            }

            local.touchIfPresent(manifestRef.pieceCid)
            residentInSession += nextIdx
            checkAndNotifyCompletion()
        }
    }

    private fun findNextMissingLeafIndex(anchor: Int): Int {
        for (i in anchor until orderedLeaves.size) {
            if (!local.hasBlock(orderedLeaves[i].pieceCid)) return i
        }
        for (i in 0 until anchor) {
            if (!local.hasBlock(orderedLeaves[i].pieceCid)) return i
        }
        return -1
    }

    private fun unwrapAndVerifyLeaf(
        leaf: FblLeaf,
        file: File,
        cacheInMemory: Boolean,
    ): ByteArray {
        val payload = CarV1.unwrapPayload(file)
        verifyRawLeafCid(leaf.cid, payload, leaf.pieceCid)
        if (cacheInMemory) {
            synchronized(leafCacheLock) {
                if (!closed.get()) {
                    leafCache[leaf.cid.toHexKey()] = payload
                }
            }
        }
        return payload
    }

    private fun verifyRawLeafCid(cid: ByteArray, payload: ByteArray, pieceCid: String) {
        if (cid.size < SHA256_BYTES) {
            throw FblInvalidNodeException("malformed FBL leaf CID")
        }
        val actual = MessageDigest.getInstance("SHA-256").digest(payload)
        val digestOffset = cid.size - SHA256_BYTES
        for (i in 0 until SHA256_BYTES) {
            if (actual[i] != cid[digestOffset + i]) {
                local.remove(pieceCid)
                throw FblInvalidNodeException(
                    "FBL leaf ${FblCids.encode(cid)} failed SHA-256 integrity check",
                )
            }
        }
    }

    private fun leafRefFor(leaf: FblLeaf): PieceRef = PieceRef(
        pieceCid = leaf.pieceCid,
        size = 0,
        providerServiceUrls = manifestRef.providerServiceUrls,
        walletAddress = manifestRef.walletAddress,
        cdnEnabled = manifestRef.cdnEnabled,
        chain = manifestRef.chain,
        trustlessGateways = manifestRef.trustlessGateways,
    )

    private fun areAllPiecesResident(): Boolean =
        rawLeaf == null && local.hasBlock(manifestRef.pieceCid) &&
            orderedLeaves.all { leaf -> local.hasBlock(leaf.pieceCid) }

    private fun checkAndNotifyCompletion() {
        if (closed.get() || !areAllPiecesResident()) return
        local.touchIfPresent(manifestRef.pieceCid)
        if (!completionFired.compareAndSet(false, true)) return
        val toInvoke: List<() -> Unit>
        synchronized(listenersLock) {
            toInvoke = listeners.toList()
            listeners.clear()
        }
        for (listener in toInvoke) {
            runCatching { listener() }
        }
    }

    private fun ensureOpen() {
        validateScope?.invoke()
        if (closed.get()) {
            throw InterruptedIOException("FblSession for ${manifestRef.pieceCid} is closed")
        }
    }

    private fun ensureOpenCoroutine() {
        validateScope?.invoke()
        if (closed.get()) {
            throw CancellationException("FblSession for ${manifestRef.pieceCid} is closed")
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        prefetchJob?.cancel()
        sessionScope?.cancel(CancellationException("FblSession closed"))
        synchronized(inflightLock) {
            inflightLeaves.values.forEach { it.cancel() }
            inflightLeaves.clear()
        }
        synchronized(leafCacheLock) {
            leafCache.clear()
        }
        synchronized(listenersLock) {
            listeners.clear()
        }
        runCatching { pinHandle?.close() }
    }

    internal companion object {
        /** Holds current leaf + adjacent boundary leaf (~16.6 MiB max at 8.32 MiB/leaf). */
        const val MAX_CACHED_LEAVES = 2
        private const val SHA256_BYTES = 32
    }
}
