package cloud.filecoin.foc.cache

import kotlinx.coroutines.CancellationException
import java.io.InterruptedIOException

/**
 * Haven-AOL Flexible Byte Layout (FBL) — reader side.
 *
 * FBL (https://ipld.io/specs/advanced-data-layouts/fbl/spec/) lets one root
 * CID cover a file of any size: a root `NestedByteList` of
 * `[length, link]` entries, each link pointing at another
 * `FlexibleByteLayout` stored in its own Filecoin piece. Files larger than
 * one piece (~1 GiB Synapse cap) are stored as many pieces under one root
 * CID and range-read back through this reader.
 *
 * This is the Kotlin port of the reader half of `haven_aol.fbl` (Python)
 * and `fbl.ts` (TypeScript) in haven-aol. It is pinned to the shared
 * vectors in `tests/fixtures/fbl-vectors.json` (haven-aol), copied into
 * this repo's test resources; all three implementations must agree.
 *
 * The reader is transport-agnostic: the caller supplies a whole-block
 * [fetchBlock] by CID bytes (sub-block range support is never required).
 * On Android, back it with [FocCache.get] / [SeekablePiece] by resolving
 * each CID to the [PieceRef] under which that block was stored, e.g.:
 *
 * ```
 * val reader = FblReader(rootCid) { cid -> runBlocking { cache.get(refFor(cid)) } }
 * val bytes = reader.readAt(offset, length)
 * ```
 *
 * Design notes (mirroring haven-aol):
 *
 * * DAG-CBOR is hand-rolled below (ints, byte strings, lists, tag-42
 *   links; shortest-form only, non-canonical input rejected).
 * * Encryption order is encrypt-then-slice (consumer-side): FBL lengths
 *   are stored-byte lengths. [Fbl.LEAF_SIZE_BYTES] is an encoder
 *   parameter, never baked into this reader.
 * * **Length is not secure** (FBL spec): a malicious encoder can declare
 *   any length. Declared lengths never drive quota, billing, buffer
 *   allocation, or piece-size accounting; every fetched leaf is checked
 *   against its declared length and any mismatch raises.
 * * Fetched intermediate nodes are cached per instance; leaf bytes are
 *   not cached beyond the current read.
 * * [readAt] is blocking (like [SeekablePiece.readAt]); call it off the
 *   main thread.
 */
object Fbl {
    /** Default leaf size: 32 FEE STREAM strides (260,096 x 32). Encoder-side only. */
    const val LEAF_SIZE_BYTES: Long = 8_323_072L

    /** Max entries per NestedByteList node. */
    const val FANOUT: Int = 1024

    /** Reader hard limit on tree depth (links and nested lists). */
    const val MAX_DEPTH: Int = 10

    /** Reader hard limit on leaf count (tree-bomb guard). */
    const val MAX_LEAVES: Int = 1_000_000

    /** Layout signalling tag consumers record alongside the root CID. */
    const val LAYOUT_ID: String = "fbl-v1"
}

/** Base for all FBL failures. */
open class FblException(message: String, cause: Throwable? = null) :
    IllegalArgumentException(message, cause)

/** A fetched leaf/node length differs from its declared length. */
class FblLengthMismatchException(message: String) : FblException(message)

/** Tree nesting exceeds [Fbl.MAX_DEPTH]. */
class FblDepthExceededException(message: String) : FblException(message)

/** Tree declares more than [Fbl.MAX_LEAVES] leaves. */
class FblTooManyLeavesException(message: String) : FblException(message)

/** Malformed CID/CBOR/node, missing block, or out-of-range read. */
class FblInvalidNodeException(message: String, cause: Throwable? = null) :
    FblException(message, cause)

/** Whole-block fetch by CID bytes, supplied by the consumer. */
fun interface FblBlockFetcher {
    /** Return the whole block for [cid]; throw on failure. */
    fun fetch(cid: ByteArray): ByteArray
}

class FblReader(
    rootCid: ByteArray,
    private val fetchBlock: (ByteArray) -> ByteArray,
) {
    constructor(rootCid: ByteArray, fetcher: FblBlockFetcher) :
        this(rootCid, { cid -> fetcher.fetch(cid) })

    private val root: ByteArray = rootCid.copyOf()
    private val nodeCache = HashMap<String, ByteArray>()
    private var segments: List<Segment>? = null

    init {
        parseCid(root)
    }

    private class Segment(
        var length: Long?,
        val cid: ByteArray? = null,
        val inline: ByteArray? = null,
    )

    // -- fetching ------------------------------------------------------

    private fun fetch(cid: ByteArray, node: Boolean): ByteArray {
        val key = cid.toHex()
        if (node) nodeCache[key]?.let { return it }
        val data = try {
            fetchBlock(cid.copyOf())
        } catch (e: FblException) {
            throw e
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw InterruptedIOException(e.message ?: "FBL block fetch interrupted").apply {
                initCause(e)
            }
        } catch (e: InterruptedIOException) {
            throw e
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw FblInvalidNodeException("fetchBlock failed for CID: ${e.message}", e)
        }
        if (node) nodeCache[key] = data
        return data
    }

    // -- flattening ----------------------------------------------------

    private fun flattenCid(cid: ByteArray, depth: Int, declared: Long?): List<Segment> {
        if (depth > Fbl.MAX_DEPTH) {
            throw FblDepthExceededException("tree deeper than MAX_DEPTH=${Fbl.MAX_DEPTH}")
        }
        return when (val codec = parseCid(cid)) {
            CODEC_RAW -> listOf(Segment(declared, cid = cid.copyOf()))
            CODEC_DAG_CBOR -> flattenValue(cborDecode(fetch(cid, node = true)), depth, declared)
            else -> throw FblInvalidNodeException("unsupported CID codec 0x${codec.toString(16)}")
        }
    }

    private fun flattenValue(value: Any?, depth: Int, declared: Long?): List<Segment> {
        if (depth > Fbl.MAX_DEPTH) {
            throw FblDepthExceededException("tree deeper than MAX_DEPTH=${Fbl.MAX_DEPTH}")
        }
        return when (value) {
            is ByteArray -> {
                if (declared != null && value.size.toLong() != declared) {
                    throw FblLengthMismatchException(
                        "inline bytes length ${value.size} != declared $declared",
                    )
                }
                listOf(Segment(value.size.toLong(), inline = value))
            }
            is FblLink -> flattenCid(value.cid, depth + 1, declared)
            is List<*> -> {
                val out = ArrayList<Segment>()
                for (element in value) out.addAll(flattenNestedByte(element, depth))
                if (declared != null) {
                    var sum = 0L
                    for (seg in out) {
                        val n = seg.length
                            ?: throw FblLengthMismatchException(
                                "node length sum has unknown segment != declared $declared",
                            )
                        sum += n
                    }
                    if (sum != declared) {
                        throw FblLengthMismatchException(
                            "node length sum $sum != declared $declared",
                        )
                    }
                }
                out
            }
            else -> throw FblInvalidNodeException("invalid FBL node value: ${value?.javaClass}")
        }
    }

    private fun flattenNestedByte(element: Any?, depth: Int): List<Segment> {
        return when (element) {
            is ByteArray -> listOf(Segment(element.size.toLong(), inline = element))
            is List<*> -> {
                if (element.size != 2) {
                    throw FblInvalidNodeException("NestedFBL entry must be [length, part]")
                }
                val length = element[0] as? Long
                    ?: throw FblInvalidNodeException("NestedFBL length is not an int")
                if (length < 0) {
                    throw FblLengthMismatchException("negative declared length $length")
                }
                flattenValue(element[1], depth + 1, length)
            }
            else -> throw FblInvalidNodeException("NestedByte must be bytes or [length, part]")
        }
    }

    @Synchronized
    private fun loadSegments(): List<Segment> {
        segments?.let { return it }
        val flat = flattenCid(root, 0, null)
        if (flat.size > Fbl.MAX_LEAVES) {
            throw FblTooManyLeavesException("tree has more than MAX_LEAVES=${Fbl.MAX_LEAVES} leaves")
        }
        segments = flat
        return flat
    }

    // -- RangeSource surface --------------------------------------------

    /**
     * Declared total length (sum of root-level declared lengths).
     *
     * WARNING (FBL spec, "length is not secure"): this is a hint
     * verified leaf-by-leaf on read. Never use it for quota, billing,
     * buffer allocation, or piece-size accounting — use actual piece
     * sizes for those.
     */
    fun size(): Long {
        var total = 0L
        for (seg in loadSegments()) {
            if (seg.length == null) seg.length = fetchLeaf(seg).size.toLong()
            total += seg.length!!
        }
        return total
    }

    private fun fetchLeaf(seg: Segment): ByteArray {
        val data = fetch(requireNotNull(seg.cid), node = false)
        val declared = seg.length
        if (declared != null && data.size.toLong() != declared) {
            throw FblLengthMismatchException(
                "leaf length ${data.size} != declared $declared",
            )
        }
        return data
    }

    /**
     * Return exactly [length] bytes at [offset].
     *
     * Out-of-range or short reads raise; nothing is ever padded.
     */
    fun readAt(offset: Long, length: Int): ByteArray {
        require(offset >= 0) { throw FblInvalidNodeException("offset must be non-negative") }
        require(length >= 0) { throw FblInvalidNodeException("length must be non-negative") }
        if (length == 0) return ByteArray(0)
        val total = size()
        if (offset + length.toLong() > total) {
            throw FblInvalidNodeException(
                "read [$offset, ${offset + length}) exceeds size $total",
            )
        }
        val out = ByteArray(length)
        var written = 0
        var pos = 0L
        val end = offset + length.toLong()
        for (seg in loadSegments()) {
            val segLen = seg.length!!
            val segEnd = pos + segLen
            if (segEnd <= offset) {
                pos = segEnd
                continue
            }
            if (pos >= end) break
            val lo = maxOf(offset - pos, 0L)
            val hi = minOf(end - pos, segLen)
            val count = (hi - lo).toInt()
            val inline = seg.inline
            if (inline != null) {
                inline.copyInto(out, written, lo.toInt(), hi.toInt())
            } else {
                fetchLeaf(seg).copyInto(out, written, lo.toInt(), hi.toInt())
            }
            written += count
            pos = segEnd
        }
        if (written != length) {
            throw FblLengthMismatchException("short read: wanted $length, got $written")
        }
        return out
    }

    private companion object {
        const val CODEC_RAW = 0x55L
        const val CODEC_DAG_CBOR = 0x71L
        const val HASH_SHA2_256 = 0x12L
    }
}

// -- Minimal deterministic DAG-CBOR (decode only) -----------------------

private class CborReader(private val data: ByteArray) {
    var pos: Int = 0
        private set

    fun readValue(depth: Int): Any? {
        if (depth > 64) throw FblInvalidNodeException("CBOR nesting too deep")
        val (major, value) = readHead()
        return when (major) {
            0 -> value.toLongChecked()
            1 -> -1L - value.toLongChecked()
            2 -> {
                val len = value.toLongChecked()
                if (len < 0 || pos + len > data.size) {
                    throw FblInvalidNodeException("truncated CBOR byte string")
                }
                val out = data.copyOfRange(pos, pos + len.toInt())
                pos += len.toInt()
                out
            }
            4 -> {
                val count = value.toLongChecked()
                if (count < 0 || count > 1_000_000_000L) {
                    throw FblInvalidNodeException("CBOR list too large")
                }
                val items = ArrayList<Any?>(minOf(count, 4096L).toInt())
                repeat(count.toInt()) { items.add(readValue(depth + 1)) }
                items
            }
            6 -> {
                if (value != 42uL) throw FblInvalidNodeException("unsupported CBOR tag $value")
                val raw = readValue(depth + 1)
                if (raw !is ByteArray || raw.size < 2 || raw[0] != 0.toByte()) {
                    throw FblInvalidNodeException("malformed tag-42 link")
                }
                // Link is private to FblReader's companion scope via file-private holder.
                CborLink(raw.copyOfRange(1, raw.size))
            }
            else -> throw FblInvalidNodeException("unsupported CBOR major type $major")
        }
    }

    private fun readHead(): Pair<Int, ULong> {
        if (pos >= data.size) throw FblInvalidNodeException("truncated CBOR")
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
        if (pos + width > data.size) throw FblInvalidNodeException("truncated CBOR")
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

/** File-private link holder bridging [CborReader] output to [FblReader]. */
private class CborLink(val cid: ByteArray)

private fun cborDecode(data: ByteArray): Any? {
    val reader = CborReader(data)
    val value = reader.readValue(0)
    if (reader.pos != data.size) {
        throw FblInvalidNodeException("trailing bytes after CBOR value")
    }
    return unwrapLinks(value)
}

private fun unwrapLinks(value: Any?): Any? = when (value) {
    is CborLink -> FblLink(value.cid)
    is List<*> -> value.map { unwrapLinks(it) }
    else -> value
}

/** Link type visible to [FblReader.flattenValue] (see [unwrapLinks]). */
private class FblLink(val cid: ByteArray)

// -- CIDs -----------------------------------------------------------------

private fun readVarint(data: ByteArray, start: Int): Pair<Long, Int> {
    var result = 0L
    var shift = 0
    var pos = start
    while (true) {
        if (pos >= data.size || shift > 63) throw FblInvalidNodeException("malformed CID varint")
        val byte = data[pos].toInt() and 0xFF
        pos++
        result = result or ((byte and 0x7F).toLong() shl shift)
        if (byte and 0x80 == 0) return result to pos
        shift += 7
    }
}

/** Return the codec of a CIDv1 sha2-256 CID, or throw [FblInvalidNodeException]. */
private fun parseCid(cid: ByteArray): Long {
    if (cid.isEmpty()) throw FblInvalidNodeException("CID is empty")
    var pos = 0
    val (version, p1) = readVarint(cid, pos); pos = p1
    if (version != 1L) throw FblInvalidNodeException("CID version is not 1")
    val (codec, p2) = readVarint(cid, pos); pos = p2
    val (hashType, p3) = readVarint(cid, pos); pos = p3
    if (hashType != 0x12L) throw FblInvalidNodeException("CID hash is not sha2-256")
    val (digestLen, p4) = readVarint(cid, pos); pos = p4
    if (digestLen != 32L || pos + digestLen != cid.size.toLong()) {
        throw FblInvalidNodeException("malformed CID digest")
    }
    return codec
}

private fun ByteArray.toHex(): String {
    val sb = StringBuilder(size * 2)
    for (b in this) sb.append("%02x".format(b.toInt() and 0xFF))
    return sb.toString()
}
