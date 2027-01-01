package cloud.filecoin.foc.cache

/**
 * Minimal deterministic DAG-CBOR decoder for the manifest layer.
 *
 * [FblReader] carries its own decode-only reader pinned to the haven-aol
 * vectors; this one exists because CAR headers and the FBL manifest index
 * block need major types the reader never sees: text strings (major 3) and
 * maps (major 5). Supported: unsigned/negative ints, byte strings, text
 * strings, lists, string-keyed maps, and tag-42 CID links. Shortest-form
 * only; non-canonical input, indefinite lengths, floats, and other tags
 * are rejected.
 *
 * Decoded values are [Long], [ByteArray], [String], [List], [Map] with
 * string keys, and [DagCbor.Link] for tag-42 links.
 */
internal object DagCbor {

    /** A tag-42 CID link: raw CID bytes (without the 0x00 multibase prefix). */
    class Link(val cid: ByteArray)

    /** Decode exactly one value; trailing bytes are an error. */
    fun decode(data: ByteArray): Any? {
        val reader = Reader(data)
        val value = reader.readValue(0)
        if (reader.pos != data.size) {
            throw FblInvalidNodeException("trailing bytes after CBOR value")
        }
        return value
    }

    /** Separate COSE profile: integer labels and detached (null) payloads.
     * DAG-CBOR callers continue to reject those encodings. */
    internal fun coseValue(data: ByteArray, start: Int = 0): Pair<Any?, Int> {
        val reader = Reader(data, true, start)
        return reader.readValue(0) to reader.pos
    }

    private class Reader(private val data: ByteArray, val cose: Boolean = false, start: Int = 0) {
        var pos: Int = start
            private set

        private fun truncated(message: String): Nothing {
            if (cose) throw java.io.EOFException(message)
            throw FblInvalidNodeException(message)
        }

        fun readValue(depth: Int): Any? {
            if (depth > 64) throw FblInvalidNodeException("CBOR nesting too deep")
            val (major, value) = readHead()
            return when (major) {
                0 -> value.toLongChecked()
                1 -> -1L - value.toLongChecked()
                2 -> {
                    val len = value.toLongChecked()
                    if (len > data.size - pos) {
                        truncated("truncated CBOR byte string")
                    }
                    val out = data.copyOfRange(pos, pos + len.toInt())
                    pos += len.toInt()
                    out
                }
                3 -> {
                    val len = value.toLongChecked()
                    if (len > data.size - pos) {
                        truncated("truncated CBOR text string")
                    }
                    val out = data.copyOfRange(pos, pos + len.toInt())
                        .toString(Charsets.UTF_8)
                    pos += len.toInt()
                    out
                }
                4 -> {
                    val count = value.toLongChecked()
                    if (count < 0 || count > 1_000_000_000L) {
                        throw FblInvalidNodeException("CBOR list too large")
                    }
                    if (cose) require(count <= 256)
                    val items = ArrayList<Any?>(minOf(count, 4096L).toInt())
                    repeat(count.toInt()) { items.add(readValue(depth + 1)) }
                    items
                }
                5 -> {
                    val count = value.toLongChecked()
                    if (count < 0 || count > 1_000_000_000L) {
                        throw FblInvalidNodeException("CBOR map too large")
                    }
                    if (cose) require(count <= 256)
                    val items = LinkedHashMap<Any, Any?>()
                    repeat(count.toInt()) {
                        val key = readValue(depth + 1)
                        if (key !is String && !(cose && key is Long)) {
                            throw FblInvalidNodeException("CBOR map key is not text")
                        }
                        if (cose) require(!items.containsKey(key)) { "duplicate COSE label" }
                        items[requireNotNull(key)] = readValue(depth + 1)
                    }
                    items
                }
                6 -> {
                    if (cose || value != 42uL) throw FblInvalidNodeException("unsupported CBOR tag $value")
                    val raw = readValue(depth + 1)
                    if (raw !is ByteArray || raw.size < 2 || raw[0] != 0.toByte()) {
                        throw FblInvalidNodeException("malformed tag-42 link")
                    }
                    Link(raw.copyOfRange(1, raw.size))
                }
                7 -> if (cose && value == 22uL) null else throw FblInvalidNodeException("unsupported simple value")
                else -> throw FblInvalidNodeException("unsupported CBOR major type $major")
            }
        }

        private fun readHead(): Pair<Int, ULong> {
            if (pos >= data.size) truncated("truncated CBOR")
            val first = data[pos].toInt() and 0xFF
            pos++
            val major = first shr 5
            val info = first and 0x1F
            if (info < 24) return major to info.toULong()
            val width = when (info) {
                24 -> 1
                25 -> 2
                26 -> 4
                27 -> 8
                else -> throw FblInvalidNodeException("non-canonical or indefinite CBOR length")
            }
            if (pos + width > data.size) truncated("truncated CBOR")
            var value = 0uL
            repeat(width) {
                value = (value shl 8) or (data[pos].toInt() and 0xFF).toULong()
                pos++
            }
            val minimum = when (info) {
                24 -> 24uL
                25 -> 0x100uL
                26 -> 0x10000uL
                else -> 0x1_0000_0000uL
            }
            if (value < minimum) throw FblInvalidNodeException("non-shortest-form CBOR integer")
            return major to value
        }

        private fun ULong.toLongChecked(): Long {
            if (this > Long.MAX_VALUE.toULong()) {
                throw FblInvalidNodeException("CBOR integer too large")
            }
            return toLong()
        }
    }
}

/** Lowercase hex key for a CID byte string (block-map keys). */
internal fun ByteArray.toHexKey(): String {
    val sb = StringBuilder(size * 2)
    for (b in this) sb.append("%02x".format(b.toInt() and 0xFF))
    return sb.toString()
}
