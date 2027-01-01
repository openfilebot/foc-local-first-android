package cloud.filecoin.foc.cache

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Positional authenticated plaintext over policy-bound ciphertext. No plaintext cache. */
class FeePlayback private constructor(
    private val header: Header,
    private val key: ByteArray,
    private val source: Closeable,
    private val validate: () -> Unit,
    private val fetch: suspend (Long, Int) -> ByteArray,
) : Closeable {
    val length: Long get() = header.plainSize
    @Volatile private var closed = false

    private fun checkOpen() {
        if (closed) throw IOException("closed FEE playback")
        validate()
    }

    private suspend fun chunk(index: Long): ByteArray {
        checkOpen()
        val last = index == header.chunks - 1
        val stride = header.chunkSize + 16L
        val count = if (last) header.bodySize - index * stride else stride
        val sealed = fetch(header.size + index * stride, count.toInt())
        checkOpen()
        if (sealed.size != count.toInt()) throw EOFException("short FEE chunk")
        val nonce = if (header.iv.size == 7) {
            ByteBuffer.allocate(12).put(header.iv).putInt(index.toInt()).put(if (last) 1 else 0).array()
        } else header.iv
        val secret = synchronized(key) {
            checkOpen()
            SecretKeySpec(key, "AES")
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(128, nonce))
        cipher.updateAAD(header.aad)
        return cipher.doFinal(sealed)
    }

    /** Fails the entire request on any missing chunk or authentication failure. */
    suspend fun readAt(offset: Long, count: Int): ByteArray = withContext(Dispatchers.IO) {
        checkOpen()
        require(offset in 0..length && count >= 0 && count.toLong() <= length - offset)
        val result = ByteArray(count)
        var written = 0
        try {
            while (written < count) {
                currentCoroutineContext().ensureActive()
                val at = offset + written
                val plain = chunk(at / header.chunkSize)
                try {
                    val start = (at % header.chunkSize).toInt()
                    val n = minOf(count - written, plain.size - start)
                    if (n <= 0) throw EOFException("short plaintext")
                    plain.copyInto(result, written, start, start + n)
                    written += n
                } finally {
                    plain.fill(0)
                }
            }
            checkOpen()
            result
        } catch (e: Throwable) {
            result.fill(0)
            throw e
        }
    }

    override fun close() {
        synchronized(key) {
            if (closed) return
            closed = true
            key.fill(0)
        }
        source.close()
    }

    private data class Header(
        val size: Int, val bodySize: Long, val chunkSize: Long, val chunks: Long,
        val iv: ByteArray, val aad: ByteArray, val wrapped: List<ByteArray>?,
    ) {
        val plainSize = bodySize - chunks * 16

        fun contentKey(input: ByteArray): ByteArray {
            if (wrapped == null) return input.copyOf()
            val unwrap = Cipher.getInstance("AESWrap")
            for (candidate in wrapped) {
                try {
                    unwrap.init(Cipher.UNWRAP_MODE, SecretKeySpec(input, "AES"))
                    return unwrap.unwrap(candidate, "AES", Cipher.SECRET_KEY).encoded
                } catch (_: GeneralSecurityException) {
                    // A different recipient may match this key.
                }
            }
            throw GeneralSecurityException("no matching FEE recipient")
        }
    }

    internal companion object {
        private const val MAX_HEADER = 1 shl 20
        private val understoodCritical = setOf(1L, 5L, -1L, -65789L)

        suspend fun open(
            total: Long, input: ByteArray, source: Closeable, validate: () -> Unit,
            fetch: suspend (Long, Int) -> ByteArray,
        ): FeePlayback {
            var session: FeePlayback? = null
            try {
                require(input.size == 32 && total > 16)
                val header = withContext(Dispatchers.IO) {
                    probe(total, validate, fetch)
                }
                val player = FeePlayback(header, header.contentKey(input), source, validate, fetch)
                session = player
                // Authenticate the header and first tag even for empty plaintext.
                withContext(Dispatchers.IO) { player.chunk(0).fill(0) }
                player.checkOpen()
                return player
            } catch (e: Throwable) {
                session?.close() ?: source.close()
                throw e
            }
        }

        private suspend fun probe(
            total: Long, validate: () -> Unit, fetch: suspend (Long, Int) -> ByteArray,
        ): Header {
            var count = minOf(total, 4096L).toInt()
            while (true) {
                validate()
                val bytes = fetch(0, count)
                validate()
                if (bytes.size != count) throw EOFException("short FEE probe")
                val recipients = when (bytes[0].toInt() and 255) {
                    0xd0 -> false
                    0xd8 -> { require(bytes[1] == 96.toByte()); true }
                    else -> throw IOException("expected COSE Encrypt0 or Encrypt")
                }
                val (value, size) = try {
                    DagCbor.coseValue(bytes, if (recipients) 2 else 1)
                } catch (e: EOFException) {
                    if (count >= MAX_HEADER || count.toLong() >= total) throw e
                    count = minOf(total, MAX_HEADER.toLong(), count * 4L).toInt()
                    continue
                }
                require(value is List<*> && value.size == (if (recipients) 4 else 3))
                val protected = value[0] as? ByteArray ?: throw IOException("missing protected bytes")
                val extra = value[1] as? Map<*, *> ?: throw IOException("missing COSE headers")
                require(value[2] == null)
                val (labels, used) = DagCbor.coseValue(protected)
                require(used == protected.size && labels is Map<*, *>)
                require(labels.keys.none { it in extra } && 6L !in labels && 6L !in extra && 2L !in extra)
                if (2L in labels) {
                    val critical = labels[2L]
                    require(critical is List<*> && critical.isNotEmpty() &&
                        critical.all { it is Long && it in understoodCritical && it in labels })
                }
                val stream = when (labels[1L]) {
                    -65793L -> true
                    3L -> false
                    else -> throw IOException("unsupported FEE algorithm")
                }
                val iv = (labels[5L] ?: extra[5L]) as? ByteArray ?: throw IOException("missing IV")
                require(iv.size == (if (stream) 7 else 12))
                val body = total - size
                require(body >= 16)
                val chunk = if (stream) {
                    val n = labels[-1L]
                    require(n is Long && n in 4096L..16_777_216L)
                    n
                } else {
                    require(body <= 33_554_432L + 16)
                    maxOf(body - 16, 1L)
                }
                val chunks = 1 + (body - 1) / (chunk + 16)
                require(chunks <= 0x1_0000_0000L)
                if (chunks > 1) require(body - (chunks - 1) * (chunk + 16) > 16)
                if (-65789L in labels) require(labels[-65789L] == body - chunks * 16)
                val wrapped = if (recipients) recipientsOf(value[3]) else null
                val context = if (recipients) "Encrypt" else "Encrypt0"
                // The decoder enforces shortest-form byte lengths. Preserve the exact
                // protected bstr (including its length) when constructing Enc_structure.
                val start = if (recipients) 3 else 2
                val prefix = when (val n = bytes[start].toInt() and 31) {
                    in 0..23 -> 1
                    24 -> 2
                    25 -> 3
                    26 -> 5
                    else -> throw IOException("invalid protected length $n")
                }
                val aad = byteArrayOf(0x83.toByte(), (0x60 + context.length).toByte()) +
                    context.toByteArray() + bytes.copyOfRange(start, start + prefix + protected.size) + 0x40.toByte()
                return Header(size, body, chunk, chunks, iv, aad, wrapped)
            }
        }

        private fun recipientsOf(value: Any?): List<ByteArray> {
            require(value is List<*> && value.size in 1..16)
            return value.mapNotNull { entry ->
                require(entry is List<*> && entry.size >= 3)
                val params = entry[1] as? Map<*, *> ?: throw IOException("invalid recipient")
                if (params[1L] != -5L) return@mapNotNull null
                val protected = entry[0]
                val wrapped = entry[2]
                require(protected is ByteArray && protected.isEmpty() && wrapped is ByteArray && wrapped.size == 40)
                wrapped
            }
        }
    }
}
