package cloud.filecoin.foc.cache

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import java.net.Socket
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.RandomAccessFile
import java.net.Inet4Address
import java.net.Proxy
import java.security.MessageDigest

enum class RetrievalPolicy { DeviceOnly, LocalOnly, LocalFirst, RemoteOnly }

/** Metadata must be available offline. carPiece, when present, describes a single-frame CAR. */
@Serializable
data class RawContentRef(val encryptedRootCid: String, val logicalSize: Long, val carPiece: PieceRef? = null) {
    init {
        require(logicalSize >= 0 && encryptedRootCid.length == 59)
        val cid = FblCids.decode(encryptedRootCid)
        require(cid.size == 36 && cid.copyOf(4).contentEquals(byteArrayOf(1, 0x55, 0x12, 32)) &&
            FblCids.encode(cid) == encryptedRootCid)
    }
}

/** Caller-selected numeric endpoint. No hostname resolution or system proxy. */
class LanGateway(internal val address: Inet4Address, internal val port: Int, internal val timeoutMillis: Long) {
    init {
        require(address.isSiteLocalAddress || address.isLoopbackAddress)
        require(port in 1..65535 && timeoutMillis in 1..Int.MAX_VALUE.toLong())
    }
    internal val base = "http://${address.hostAddress}:$port"
}

internal class RawNetwork(private val allowLoopback: Boolean = false) {
    private var discovery: VaultDiscovery? = null
    private var binding: ((Socket, Inet4Address) -> Unit)? = null
    @Synchronized fun enable(epoch: Long, browser: VaultDiscovery?, bind: (Socket, Inet4Address) -> Unit) {
        check(!closed && epoch == generation && binding == null && active.isEmpty())
        binding = bind
        discovery = browser
    }

    suspend fun discover(epoch: Long): List<LanGateway> {
        val browser = synchronized(this) {
            if (epoch != generation || closed) throw IOException("LAN network changed")
            discovery
        }
        return browser?.resolve() ?: emptyList()
    }
    private val active = mutableMapOf<Socket, RawContentReader>()
    @Synchronized fun browser(epoch: Long): VaultDiscovery? {
        if (closed || epoch != generation) throw IOException("LAN network changed")
        return discovery
    }
    @Volatile var generation = 0L
        private set
    @Volatile var closed = false
        private set

    @Synchronized fun invalidate(closing: Boolean = false) {
        closed = closed || closing
        generation++
        discovery?.close()
        discovery = null
        active.keys.toList().forEach { it.close() }
        active.clear()
        binding = null
    }

    @Synchronized fun cancel(reader: RawContentReader) {
        active.filterValues { it === reader }.keys.forEach { it.close() }
    }

    suspend fun read(reader: RawContentReader, epoch: Long, gateway: LanGateway, ref: RawContentRef, start: Long, n: Int): ByteArray {
        // readAt already runs on Dispatchers.IO. Closing the socket interrupts blocking I/O.
        return suspendCancellableCoroutine { cont ->
            cont.resumeWith(runCatching {
                Socket(Proxy.NO_PROXY).use { socket ->
                    val bind = synchronized(this) {
                        if (closed || reader.closed || epoch != generation) throw IOException("LAN network changed")
                        active[socket] = reader
                        binding
                    }
                    try {
                        cont.invokeOnCancellation { socket.close() }
                        if (bind != null) bind(socket, gateway.address)
                        else if (!allowLoopback || !gateway.address.isLoopbackAddress)
                            throw IOException("no authorized Vault network")
                        VaultHttp.read(socket, gateway, ref, start, n)
                    } finally {
                        synchronized(this) { active.remove(socket) }
                    }
                }
            })
        }
    }
}

/** Partial ciphertext is provisional. Authenticate sealed chunks before releasing plaintext.
 * A reader never publishes gateway ranges into the piece store. */
class RawContentReader internal constructor(
    private val ref: RawContentRef,
    private val policy: RetrievalPolicy,
    private val gateways: List<LanGateway>,
    private val local: LocalStore,
    private val remote: Retriever,
    private val network: RawNetwork,
) : Closeable {
    val length: Long get() = ref.logicalSize
    private val epoch = network.generation
    private val root = FblCids.decode(ref.encryptedRootCid)
    private val digest = root.copyOfRange(4, 36)
    private val acquire = Mutex()
    private var verified: RandomAccessFile? = null
    private var payload = 0L
    @Volatile internal var closed = false
        private set

    private fun ensureOpen() {
        check(!closed && !network.closed) { "closed content reader or cache" }
    }

    @Synchronized private fun cached(at: Long, n: Int): ByteArray? {
        ensureOpen()
        val file = verified ?: return null
        file.seek(payload + at)
        return ByteArray(n).also { file.readFully(it) }
    }

    private fun verify(file: File, piece: PieceRef) {
        val handle = RandomAccessFile(file, "r")
        try {
            if (piece.size != 0L && piece.size != handle.length()) throw IOException("incorrect CAR size")
            PieceCidVerifier.verifyStream(piece.pieceCid, object : InputStream() {
                override fun read() = handle.read()
                override fun read(b: ByteArray, off: Int, len: Int) = handle.read(b, off, len)
            })
            val base = CarV1.rawOffset(handle, root, length)
            handle.seek(base)
            val hash = MessageDigest.getInstance("SHA-256")
            val buffer = ByteArray(65536)
            while (true) {
                val count = handle.read(buffer)
                if (count < 0) break
                hash.update(buffer, 0, count)
            }
            if (!hash.digest().contentEquals(digest)) throw IOException("CAR payload CID mismatch")
            synchronized(this) {
                ensureOpen()
                payload = base
                verified = handle
            }
        } catch (e: Throwable) {
            handle.close()
            throw e
        }
    }

    suspend fun readAt(offset: Long, count: Int): ByteArray = withContext(Dispatchers.IO) {
        ensureOpen()
        require(offset in 0..length && count >= 0 && count.toLong() <= length - offset)
        if (count == 0) return@withContext ByteArray(0)
        cached(offset, count)?.let { return@withContext it }
        val piece = ref.carPiece
        var failure: Exception? = null
        if (piece != null && policy != RetrievalPolicy.RemoteOnly) {
            acquire.withLock {
                cached(offset, count)?.let { return@withContext it }
                local.peekFile(piece.pieceCid)?.let { file ->
                    try {
                        verify(file, piece)
                        return@withContext checkNotNull(cached(offset, count))
                    } catch (e: Exception) {
                        if (e !is IOException && e !is CarException && e !is PieceVerificationException) throw e
                        failure = e
                    }
                }
            }
        }
        if (policy == RetrievalPolicy.LocalOnly || policy == RetrievalPolicy.LocalFirst) {
            fun checkNetwork() {
                ensureOpen()
                if (epoch != network.generation) throw IOException("LAN network changed")
            }
            suspend fun attempt(gateway: LanGateway): ByteArray? {
                checkNetwork()
                try {
                    val bytes = network.read(this@RawContentReader, epoch, gateway, ref, offset, count)
                    if (count.toLong() == length &&
                        !MessageDigest.getInstance("SHA-256").digest(bytes).contentEquals(digest)
                    ) throw IOException("gateway block CID mismatch")
                    checkNetwork()
                    return bytes
                } catch (e: IOException) {
                    checkNetwork()
                    failure = e
                    return null
                }
            }
            checkNetwork()
            for (gateway in gateways) attempt(gateway)?.let { return@withContext it }
            val discovered = try {
                network.discover(epoch)
            } catch (e: IOException) {
                checkNetwork()
                failure = e
                emptyList()
            }
            for (gateway in discovered) {
                if (gateways.none { it.base == gateway.base }) attempt(gateway)?.let { return@withContext it }
            }
            checkNetwork()
        }
        if (piece == null || policy == RetrievalPolicy.LocalOnly || policy == RetrievalPolicy.DeviceOnly) {
            throw failure ?: PieceUnavailableException("no eligible source for ciphertext range")
        }
        acquire.withLock {
            cached(offset, count)?.let { return@withContext it }
            currentCoroutineContext().ensureActive()
            if (policy == RetrievalPolicy.LocalFirst && epoch != network.generation) throw IOException("LAN network changed")
            val temp = local.newTempFile()
            try {
                remote.fetchTo(piece, temp)
                verify(temp, piece)
                checkNotNull(cached(offset, count))
            } finally {
                // Android/Linux keeps the verified descriptor readable after unlink.
                temp.delete()
            }
        }
    }

    @Synchronized override fun close() {
        closed = true
        network.cancel(this)
        verified?.close()
        verified = null
    }
}
