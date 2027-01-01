package cloud.filecoin.foc.cache

import java.io.File
import java.io.RandomAccessFile

/** A byte string is not a well-formed CARv1 archive, or its root cannot be unwrapped. */
class CarException(message: String, cause: Throwable? = null) :
    IllegalArgumentException(message, cause)

/**
 * CARv1 parsing and payload unwrapping.
 *
 * Pieces served by FOC storage providers are the CARv1 archives created at
 * upload time: small files (leaves, manifests) are one raw block in a CARv1
 * envelope, so retrieving a piece yields CAR bytes, not the file bytes.
 * Consumers of [FocCache.get] have always received those raw piece bytes;
 * the FBL layer needs them decoded, which is what this type is for:
 *
 *  * [parse] turns manifest-piece bytes into the root CID plus a block map
 *    (CID bytes → block bytes), the form [FblManifest] and [FblReader]
 *    consume.
 *  * [unwrapPayload] returns the root block's bytes for a single-block raw
 *    CAR — the leaf/manifest case — and passes non-CAR bytes through
 *    unchanged, mirroring haven-cli's `extract_car_bytes`. A CAR whose root
 *    is not a raw block (e.g. a chunked UnixFS DAG-PB archive) raises
 *    [CarException]: reassembling those is the legacy single-piece path's
 *    job, not the FBL layer's.
 */
object CarV1 {

    /** A parsed CARv1: header roots and every block, keyed by CID hex. */
    class CarFile internal constructor(
        val roots: List<ByteArray>,
        val blocks: Map<String, ByteArray>,
    ) {
        /** The first (and for FBL manifests only) root CID bytes. */
        val root: ByteArray get() = roots.first()

        /** Block bytes for [cid], or null when the CAR does not carry it. */
        fun block(cid: ByteArray): ByteArray? = blocks[cid.toHexKey()]
    }

    private const val CODEC_RAW = 0x55L
    private const val HASH_SHA2_256 = 0x12L
    private const val MAX_HEADER_PROBE_BYTES = 64 * 1024
    private const val INITIAL_FILE_HEAD_BYTES = 4096
    private const val FRAME_HEAD_BYTES = 128

    /** True when [data] starts with a parseable CARv1 header. */
    fun isCarV1(data: ByteArray): Boolean = try {
        parseHeader(data)
        true
    } catch (_: Exception) {
        false
    }

    /**
     * Cheap prefix check (needs only the first few hundred bytes of a piece) deciding
     * whether a piece could be an FBL manifest: either a single-block raw CAR whose
     * payload starts with a CARv1 header rooted at a `dag-cbor` FBL root candidate,
     * or a direct CARv1 rooted at a `dag-cbor` FBL root candidate.
     *
     * Returns `false` for normal single-piece FEE blobs (`0xD8 0x60` / `0xD8 0x10`),
     * raw media files, and `dag-pb` UnixFS CARs, allowing callers to skip downloading
     * multi-megabyte non-manifest pieces whole during FBL probing.
     */
    fun isFblManifestCandidatePrefix(prefix: ByteArray): Boolean = try {
        val (outerRoots, firstSectionOffset) = parseHeader(prefix)
        val outerRoot = outerRoots.first()
        if (FblCids.isFblRootCandidate(outerRoot)) {
            true
        } else if (cidCodec(outerRoot) != CODEC_RAW) {
            false
        } else {
            val (sectionLen, afterSectionLen) = readUvarint(prefix, firstSectionOffset)
            if (sectionLen <= 0) {
                false
            } else {
                val availForCid = minOf(sectionLen, (prefix.size - afterSectionLen).toLong()).toInt()
                val cidLen = cidPrefixLengthAt(prefix, afterSectionLen, availForCid)
                val innerStart = afterSectionLen + cidLen
                if (innerStart >= prefix.size) {
                    false
                } else {
                    val innerSlice = prefix.copyOfRange(innerStart, prefix.size)
                    val (innerRoots, _) = parseHeader(innerSlice)
                    FblCids.isFblRootCandidate(innerRoots.first())
                }
            }
        }
    } catch (_: Exception) {
        false
    }

    /**
     * Parse a whole CARv1 archive into root CIDs + block map.
     *
     * @throws CarException on anything that is not a well-formed CARv1.
     */
    fun parse(data: ByteArray): CarFile {
        if (data.isEmpty()) throw CarException("empty CAR")
        val (roots, headerLen) = parseHeader(data)
        var pos = headerLen
        val blocks = LinkedHashMap<String, ByteArray>()
        while (pos < data.size) {
            val (sectionLen, afterLen) = readUvarint(data, pos)
            if (sectionLen <= 0 || afterLen + sectionLen > data.size) {
                throw CarException("truncated CAR block section")
            }
            val section = data.copyOfRange(afterLen, afterLen + sectionLen.toInt())
            val cidLen = cidPrefixLength(section)
            blocks[section.copyOf(cidLen).toHexKey()] =
                section.copyOfRange(cidLen, section.size)
            pos = afterLen + sectionLen.toInt()
        }
        if (blocks.isEmpty()) throw CarException("CAR contains no blocks")
        return CarFile(roots, blocks)
    }

    /**
     * The stored bytes inside a piece: the root raw block's bytes when
     * [data] is a CARv1, [data] itself when it is not a CAR at all.
     *
     * Walks section headers in place without copying intermediate section
     * slices, allocating only the returned root payload [ByteArray].
     *
     * @throws CarException when [data] is a CAR whose root is not raw or is malformed.
     */
    fun unwrapPayload(data: ByteArray): ByteArray {
        val (roots, firstSectionPos) = try {
            parseHeader(data)
        } catch (_: Exception) {
            return data
        }
        val root = roots.first()
        var pos = firstSectionPos
        var blockCount = 0
        var rootPayloadStart = -1
        var rootPayloadLen = -1
        while (pos < data.size) {
            val (sectionLen, afterLen) = readUvarint(data, pos)
            if (sectionLen <= 0 || afterLen + sectionLen > data.size) {
                throw CarException("truncated CAR block section")
            }
            val sectionLenInt = sectionLen.toInt()
            val cidLen = cidPrefixLengthAt(data, afterLen, sectionLenInt)
            if (cidLen == root.size && regionEquals(data, afterLen, root, 0, cidLen)) {
                rootPayloadStart = afterLen + cidLen
                rootPayloadLen = sectionLenInt - cidLen
            }
            blockCount++
            pos = afterLen + sectionLenInt
        }
        if (blockCount == 0) throw CarException("CAR contains no blocks")
        if (rootPayloadStart < 0) throw CarException("CAR archive is missing its root block")
        if (cidCodec(root) != CODEC_RAW) {
            throw CarException("CAR root is not a raw block; cannot unwrap as a single block")
        }
        return data.copyOfRange(rootPayloadStart, rootPayloadStart + rootPayloadLen)
    }

    /**
     * Single-allocation file variant of [unwrapPayload]: reads only the CAR header
     * and block-section framing prefixes via [RandomAccessFile], then reads the root
     * raw block payload directly into one [ByteArray] without buffering the surrounding
     * CAR file in memory. Non-CAR files are returned verbatim.
     *
     * @throws CarException when [file] is a CAR whose root is not raw or is malformed.
     */
    fun unwrapPayload(file: File): ByteArray {
        RandomAccessFile(file, "r").use { raf ->
            val fileLen = raf.length()
            if (fileLen == 0L) return ByteArray(0)
            if (fileLen > Int.MAX_VALUE) {
                throw CarException("CAR file exceeds maximum ByteArray size ($fileLen)")
            }
            val initialHead = ByteArray(minOf(fileLen, INITIAL_FILE_HEAD_BYTES.toLong()).toInt())
            raf.readFully(initialHead)

            val parsedHeader: Pair<List<ByteArray>, Int>? = try {
                val (headerLen, afterLen) = readUvarint(initialHead, 0)
                if (headerLen <= 0 || headerLen > MAX_HEADER_PROBE_BYTES || afterLen + headerLen > fileLen) {
                    null
                } else {
                    val needed = (afterLen + headerLen).toInt()
                    val headerBuf = if (needed <= initialHead.size) {
                        initialHead
                    } else {
                        ByteArray(needed).also {
                            raf.seek(0L)
                            raf.readFully(it)
                        }
                    }
                    parseHeader(headerBuf)
                }
            } catch (_: Exception) {
                null
            }

            if (parsedHeader == null) {
                val raw = ByteArray(fileLen.toInt())
                raf.seek(0L)
                raf.readFully(raw)
                return raw
            }

            val (roots, firstSectionPos) = parsedHeader
            val root = roots.first()
            var pos = firstSectionPos.toLong()
            var blockCount = 0
            var rootPayloadStart = -1L
            var rootPayloadLen = -1
            val frameBuf = ByteArray(FRAME_HEAD_BYTES)

            while (pos < fileLen) {
                val toRead = minOf(FRAME_HEAD_BYTES.toLong(), fileLen - pos).toInt()
                raf.seek(pos)
                raf.readFully(frameBuf, 0, toRead)
                val frameSlice = if (toRead == frameBuf.size) frameBuf else frameBuf.copyOf(toRead)
                val (sectionLen, relAfterLen) = readUvarint(frameSlice, 0)
                val sectionStart = pos + relAfterLen
                if (sectionLen <= 0 || sectionStart + sectionLen > fileLen) {
                    throw CarException("truncated CAR block section")
                }
                val cidAvail = minOf(sectionLen, (toRead - relAfterLen).toLong()).toInt()
                val cidLen = cidPrefixLengthAt(frameSlice, relAfterLen, cidAvail)
                if (cidLen > sectionLen) {
                    throw CarException("truncated CAR block section")
                }
                val payloadLen = sectionLen - cidLen
                if (cidLen == root.size && regionEquals(frameSlice, relAfterLen, root, 0, cidLen)) {
                    if (payloadLen > Int.MAX_VALUE) {
                        throw CarException("CAR root block exceeds maximum ByteArray size ($payloadLen)")
                    }
                    rootPayloadStart = sectionStart + cidLen
                    rootPayloadLen = payloadLen.toInt()
                }
                blockCount++
                pos = sectionStart + sectionLen
            }

            if (blockCount == 0) throw CarException("CAR contains no blocks")
            if (rootPayloadStart < 0L) throw CarException("CAR archive is missing its root block")
            if (cidCodec(root) != CODEC_RAW) {
                throw CarException("CAR root is not a raw block; cannot unwrap as a single block")
            }
            val out = ByteArray(rootPayloadLen)
            raf.seek(rootPayloadStart)
            raf.readFully(out)
            return out
        }
    }

    /** Strict single-frame layout. Unlike unwrapPayload, never accepts transformed bytes. */
    internal fun rawOffset(file: RandomAccessFile, root: ByteArray, size: Long): Long {
        val total = file.length()
        file.seek(0)
        val prefix = ByteArray(minOf(total, MAX_HEADER_PROBE_BYTES + 10L).toInt())
        file.readFully(prefix)
        val (roots, first) = parseHeader(prefix)
        if (roots.size != 1 || !roots.single().contentEquals(root)) throw CarException("wrong CAR root")
        file.seek(first.toLong())
        val frame = ByteArray(minOf(total - first, FRAME_HEAD_BYTES.toLong()).toInt())
        file.readFully(frame)
        val (section, n) = readUvarint(frame, 0)
        if (section != total - first - n || section - root.size != size ||
            n + root.size > frame.size || !regionEquals(frame, n, root, 0, root.size)
        ) throw CarException("invalid single-block CAR frame")
        return total - size
    }

    // -- internals --------------------------------------------------------

    /** Header roots + offset of the first block section. */
    private fun parseHeader(data: ByteArray): Pair<List<ByteArray>, Int> {
        val (headerLen, afterLen) = readUvarint(data, 0)
        if (headerLen <= 0 || afterLen + headerLen > data.size) {
            throw CarException("truncated CAR header")
        }
        val header = try {
            DagCbor.decode(data.copyOfRange(afterLen, afterLen + headerLen.toInt()))
        } catch (e: FblInvalidNodeException) {
            throw CarException("malformed CAR header: ${e.message}", e)
        }
        if (header !is Map<*, *> || header["version"] != 1L) {
            throw CarException("not a CARv1 header")
        }
        val rawRoots = header["roots"] as? List<*>
            ?: throw CarException("CAR header has no roots")
        val roots = rawRoots.map { root ->
            (root as? DagCbor.Link)?.cid ?: throw CarException("CAR root is not a CID link")
        }
        if (roots.isEmpty()) throw CarException("CAR header has no roots")
        return roots to (afterLen + headerLen.toInt())
    }

    private fun readUvarint(data: ByteArray, start: Int): Pair<Long, Int> {
        var result = 0L
        var shift = 0
        var pos = start
        while (true) {
            if (pos >= data.size || shift > 63) throw CarException("malformed CAR varint")
            val byte = data[pos].toInt() and 0xFF
            pos++
            result = result or ((byte and 0x7F).toLong() shl shift)
            if (byte and 0x80 == 0) return result to pos
            shift += 7
        }
    }

    private fun readCidVarint(data: ByteArray, start: Int): Pair<Long, Int> {
        var result = 0L
        var shift = 0
        var pos = start
        while (true) {
            if (pos >= data.size || shift > 63) {
                throw CarException("malformed CID varint in CAR block")
            }
            val byte = data[pos].toInt() and 0xFF
            pos++
            result = result or ((byte and 0x7F).toLong() shl shift)
            if (byte and 0x80 == 0) return result to pos
            shift += 7
        }
    }

    /** Length of the CIDv1 sha2-256 prefix at the start of [section]. */
    private fun cidPrefixLength(section: ByteArray): Int =
        cidPrefixLengthAt(section, 0, section.size)

    /**
     * Length of the CIDv1 sha2-256 prefix starting at [offset] within [data],
     * bounded by [maxBytes] available in the section.
     */
    private fun cidPrefixLengthAt(data: ByteArray, offset: Int, maxBytes: Int): Int {
        if (maxBytes <= 0 || offset + maxBytes > data.size) {
            throw CarException("malformed CID digest in CAR block")
        }
        val limit = offset + maxBytes
        var pos = offset
        val (version, p1) = readCidVarintBounded(data, pos, limit); pos = p1
        if (version != 1L) throw CarException("CAR block CID is not CIDv1")
        val (_, p2) = readCidVarintBounded(data, pos, limit); pos = p2
        val (hashType, p3) = readCidVarintBounded(data, pos, limit); pos = p3
        if (hashType != HASH_SHA2_256) throw CarException("CAR block CID hash is not sha2-256")
        val (digestLen, p4) = readCidVarintBounded(data, pos, limit); pos = p4
        if (digestLen != 32L || pos + digestLen > limit) {
            throw CarException("malformed CID digest in CAR block")
        }
        return (pos - offset + digestLen).toInt()
    }

    private fun readCidVarintBounded(data: ByteArray, start: Int, limit: Int): Pair<Long, Int> {
        var result = 0L
        var shift = 0
        var pos = start
        while (true) {
            if (pos >= limit || shift > 63) {
                throw CarException("malformed CID varint in CAR block")
            }
            val byte = data[pos].toInt() and 0xFF
            pos++
            result = result or ((byte and 0x7F).toLong() shl shift)
            if (byte and 0x80 == 0) return result to pos
            shift += 7
        }
    }

    private fun regionEquals(
        a: ByteArray,
        aOff: Int,
        b: ByteArray,
        bOff: Int,
        len: Int,
    ): Boolean {
        if (aOff + len > a.size || bOff + len > b.size) return false
        for (i in 0 until len) {
            if (a[aOff + i] != b[bOff + i]) return false
        }
        return true
    }

    /** Codec varint of a CIDv1 byte string. */
    private fun cidCodec(cid: ByteArray): Long {
        val (_, p1) = readCidVarint(cid, 0)
        val (codec, _) = readCidVarint(cid, p1)
        return codec
    }
}
