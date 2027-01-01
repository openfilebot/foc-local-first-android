package cloud.filecoin.foc.cache

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.DataInputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.TimeUnit

/** The single-question legacy unicast profile emitted by haven-vault advertise.
 * Never pass service names or advertised hosts to the system resolver. */
internal class VaultDiscovery(
    private val source: Inet4Address,
    private val windowMillis: Int,
    private val timeoutMillis: Long,
    private val bind: (DatagramSocket, Inet4Address?) -> Unit,
) {
    init {
        require(source.isSiteLocalAddress || source.isLoopbackAddress)
        require(windowMillis > 0 && timeoutMillis in 1..Int.MAX_VALUE.toLong())
    }

    private val mutex = Mutex()
    private var cached = emptyList<LanGateway>()
    private var validUntil = 0L
    @Volatile private var closed = false
    private var active: DatagramSocket? = null

    @Synchronized fun close() {
        closed = true
        active?.close()
    }

    suspend fun resolve(): List<LanGateway> = mutex.withLock {
        if (closed) throw IOException("stale Vault discovery")
        if (validUntil - System.nanoTime() > 0 && validUntil != 0L) return@withLock cached
        val found = linkedMapOf<String, LanGateway>()
        val start = System.nanoTime()
        val window = TimeUnit.MILLISECONDS.toNanos(windowMillis.toLong())
        var lifetime = TimeUnit.SECONDS.toNanos(10)
        DatagramSocket(null).use { socket ->
            synchronized(this) {
                if (closed) throw IOException("stale Vault discovery")
                active = socket
            }
            try {
                bind(socket, null)
                socket.bind(InetSocketAddress(source, 0))
                val target = if (source.isLoopbackAddress) source else
                    InetAddress.getByAddress(byteArrayOf(224.toByte(), 0, 0, 251.toByte()))
                val question = query(socket.localPort)
                currentCoroutineContext().ensureActive()
                socket.send(DatagramPacket(question, question.size, target, 5353))
                val buf = ByteArray(513)
                while (found.size < 16) {
                    currentCoroutineContext().ensureActive()
                    val left = window - (System.nanoTime() - start)
                    if (left <= 0) break
                    socket.soTimeout = TimeUnit.NANOSECONDS.toMillis(left).coerceIn(1, 100).toInt()
                    val packet = DatagramPacket(buf, buf.size)
                    try { socket.receive(packet) } catch (_: SocketTimeoutException) { continue }
                    val peer = packet.address as? Inet4Address ?: continue
                    if (packet.port != 5353 || packet.length > 512 ||
                        peer.isLoopbackAddress != source.isLoopbackAddress ||
                        !(peer.isLoopbackAddress || peer.isSiteLocalAddress)) continue
                    val (port, ttl) = parse(buf.copyOf(packet.length), question, peer) ?: continue
                    val gateway = LanGateway(peer, port, timeoutMillis)
                    found[gateway.base] = gateway
                    lifetime = minOf(lifetime, TimeUnit.SECONDS.toNanos(ttl.toLong()))
                }
            } finally {
                synchronized(this) { active = null }
            }
        }
        if (closed) throw IOException("stale Vault discovery")
        validUntil = if (found.isEmpty()) System.nanoTime() + minOf(window, 1_000_000_000L)
            else start + lifetime
        cached = if (validUntil - System.nanoTime() > 0) found.values.toList() else emptyList()
        cached
    }

    /** Exact unicast question only. The reply is a hint, not a trusted CID binding. */
    suspend fun lookup(peer: Inet4Address, piece: PieceRef): RawContentRef? = mutex.withLock {
        DatagramSocket(null).use { socket ->
            synchronized(this) {
                if (closed) throw IOException("stale Vault discovery")
                active = socket
            }
            try {
                bind(socket, peer)
                socket.bind(InetSocketAddress(source, 0))
                socket.connect(peer, 5353)
                val q = locatorQuery(socket.localPort, piece.pieceCid)
                currentCoroutineContext().ensureActive()
                socket.send(DatagramPacket(q, q.size, peer, 5353))
                val start = System.nanoTime()
                val buf = ByteArray(513)
                while (true) {
                    currentCoroutineContext().ensureActive()
                    val left = windowMillis - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
                    if (left <= 0) break
                    socket.soTimeout = minOf(left, 100L).toInt()
                    val packet = DatagramPacket(buf, buf.size)
                    try { socket.receive(packet) } catch (_: SocketTimeoutException) { continue }
                    locatorReply(buf.copyOf(packet.length), q, piece)?.let { return@withLock it }
                }
                null
            } finally {
                synchronized(this) { active = null }
            }
        }
    }

    companion object {
        internal fun locatorQuery(id: Int, piece: String): ByteArray {
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest(piece.toByteArray())
            return query(id).copyOf(12) + 52.toByte() + FblCids.base32Encode(digest).toByteArray() +
                service + byteArrayOf(0,16,0,1)
        }

        internal fun locatorReply(packet: ByteArray, question: ByteArray, piece: PieceRef): RawContentRef? {
            val prefix = question.copyOf().apply { this[2] = 0x84.toByte(); this[7] = 1 } +
                question.copyOfRange(12, question.size) + byteArrayOf(0,0,0,0,0)
            val len = packet.size - prefix.size - 2
            if (len !in 66..84 || !packet.copyOf(prefix.size).contentEquals(prefix) ||
                packet[prefix.size].toInt() != len + 1 || packet[prefix.size + 1].toInt() != len) return null
            val txt = String(packet, prefix.size + 2, len, Charsets.US_ASCII)
            if (!txt.matches(Regex("raw1=b[a-z2-7]{58}:[1-9][0-9]{0,18}"))) return null
            val size = txt.substringAfter(':').toLongOrNull() ?: return null
            return runCatching { RawContentRef(txt.substring(5,64), size, piece) }.getOrNull()
        }
        private val service = byteArrayOf(11) + "_haven-ipfs".toByteArray() +
            byteArrayOf(4) + "_tcp".toByteArray() + byteArrayOf(5) + "local".toByteArray() + byteArrayOf(0)
        internal fun query(id: Int) = byteArrayOf((id ushr 8).toByte(), id.toByte(), 0,0,0,1,0,0,0,0,0,0) +
            service + byteArrayOf(0,12,0,1)

        // Only self-contained uncompressed Vault answers. Reject pointers,
        // trailing records and conflicting names instead of chasing them.
        internal fun parse(bytes: ByteArray, question: ByteArray, peer: Inet4Address): Pair<Int, Int>? {
            val expected = question.copyOf().apply { this[2] = 0x84.toByte(); this[7] = 1; this[11] = 3 }
            if (bytes.size !in expected.size..512 || !bytes.copyOf(expected.size).contentEquals(expected)) return null
            val input = DataInputStream(bytes.inputStream(expected.size, bytes.size - expected.size))
            var ttl = 10
            fun read(n: Int): ByteArray {
                if (n > input.available()) throw IOException("short Vault record")
                return ByteArray(n).also { input.readFully(it) }
            }
            fun record(owner: ByteArray, type: Int): ByteArray {
                if (!read(owner.size).contentEquals(owner) || input.readUnsignedShort() != type ||
                    input.readUnsignedShort() != 1) throw IOException("unexpected Vault record")
                ttl = minOf(ttl, input.readInt())
                return read(input.readUnsignedShort())
            }
            return try {
                val instance = record(service, 12)
                val size = instance.firstOrNull()?.toInt() ?: return null
                if (size !in 1..63 || instance.size != size + 1 + service.size ||
                    !instance.copyOfRange(size + 1, instance.size).contentEquals(service)) return null
                val host = instance.copyOf(size + 1) + byteArrayOf(5) + "local".toByteArray() + byteArrayOf(0)
                val srv = record(instance, 33)
                if (srv.size != 6 + host.size || !srv.copyOfRange(6, srv.size).contentEquals(host)) return null
                val port = ((srv[4].toInt() and 255) shl 8) or (srv[5].toInt() and 255)
                val txt = byteArrayOf(3) + "v=1".toByteArray() + byteArrayOf(11) + "path=/ipfs/".toByteArray() +
                    byteArrayOf(11) + "range=bytes".toByteArray()
                if (port == 0 || !record(instance, 16).contentEquals(txt) ||
                    !record(host, 1).contentEquals(peer.address) || input.available() != 0 || ttl <= 0) null
                else port to ttl
            } catch (_: IOException) { null }
        }
    }
}
