package cloud.filecoin.foc.cache

import okio.AsyncTimeout
import okio.BufferedSource
import okio.buffer
import okio.source
import java.io.IOException
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

/** One fixed raw-block request on an already authorized socket. No URL or arbitrary headers. */
internal object VaultHttp {
    fun onLink(source: Inet4Address, prefix: Int, peer: Inet4Address): Boolean {
        if (!source.isSiteLocalAddress || !peer.isSiteLocalAddress || prefix !in 1..32) return false
        val a = source.address
        val b = peer.address
        return (0 until prefix).all { bit ->
            (a[bit / 8].toInt() xor b[bit / 8].toInt()) and (128 shr (bit % 8)) == 0
        }
    }

    fun read(socket: Socket, gateway: LanGateway, ref: RawContentRef, start: Long, count: Int): ByteArray {
        val deadline = object : AsyncTimeout() {
            override fun timedOut() { runCatching { socket.close() } }
        }
        deadline.timeout(gateway.timeoutMillis, TimeUnit.MILLISECONDS)
        deadline.enter()
        try {
            socket.connect(InetSocketAddress(gateway.address, gateway.port), gateway.timeoutMillis.toInt())
            val last = start + count - 1
            // HTTP/1.0 requests a fixed or close-delimited body, never chunked transfer.
            val request = "GET /ipfs/${ref.encryptedRootCid}?format=raw HTTP/1.0\r\n" +
                "Host: ${gateway.address.hostAddress}:${gateway.port}\r\n" +
                "Range: bytes=$start-$last\r\nAccept-Encoding: identity\r\n" +
                "Accept: application/vnd.ipld.raw\r\nConnection: close\r\n\r\n"
            socket.getOutputStream().write(request.toByteArray(Charsets.US_ASCII))
            return response(socket.source().buffer(), start, count, ref.logicalSize)
        } finally {
            if (deadline.exit()) throw java.net.SocketTimeoutException("Vault request timed out")
        }
    }

    internal fun response(input: BufferedSource, start: Long, count: Int, size: Long): ByteArray {
        var budget = 32768L
        fun line(): String {
            val end = input.indexOf(10.toByte(), 0, budget)
            if (end < 1 || input.buffer[end - 1] != 13.toByte()) throw IOException("invalid Vault headers")
            budget -= end + 1
            val value = input.readUtf8(end - 1)
            input.skip(2)
            if (value.any { it != '\t' && it !in ' '..'~' }) throw IOException("invalid Vault header byte")
            return value
        }
        val status = line().split(' ', limit = 3)
        if (status.size < 2 || status[0] !in setOf("HTTP/1.0", "HTTP/1.1") ||
            status[1] !in setOf("200", "206")) throw IOException("unexpected Vault status")
        val fields = mutableMapOf<String, String>()
        while (true) {
            val header = line()
            if (header.isEmpty()) break
            val name = header.substringBefore(':', "").lowercase()
            if (name.isEmpty() || name.any { it !in 'a'..'z' && it !in '0'..'9' && it != '-' })
                throw IOException("invalid Vault header name")
            if (name in setOf("content-range", "content-type", "content-length", "content-encoding", "transfer-encoding") &&
                fields.put(name, header.substringAfter(':').trim()) != null) throw IOException("duplicate Vault header")
        }
        val range = fields["content-range"]
        val valid = if (status[1] == "206") range.equals("bytes $start-${start + count - 1}/$size", true)
            else start == 0L && count.toLong() == size && range == null
        val length = fields["content-length"]
        if (!valid || "transfer-encoding" in fields || (length != null && length != count.toString()) ||
            !fields.getOrDefault("content-encoding", "identity").equals("identity", true) ||
            fields["content-type"]?.substringBefore(';')?.trim()?.lowercase() !in
                setOf(null, "application/octet-stream", "application/vnd.ipld.raw")
        ) throw IOException("invalid Vault range response")
        val bytes = input.readByteArray(count.toLong())
        if (length == null && !input.exhausted()) throw IOException("oversized Vault range")
        return bytes
    }
}
