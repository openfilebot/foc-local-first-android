package cloud.filecoin.foc.cache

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

    /** True when [data] starts with a parseable CARv1 header. */
    fun isCarV1(data: ByteArray): Boolean = try {
        parseHeader(data)
        true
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
     * @throws CarException when [data] is a CAR whose root is not raw.
     */
    fun unwrapPayload(data: ByteArray): ByteArray {
        if (!isCarV1(data)) return data
        val car = parse(data)
        val rootBlock = car.block(car.root)
            ?: throw CarException("CAR archive is missing its root block")
        if (cidCodec(car.root) != CODEC_RAW) {
            throw CarException("CAR root is not a raw block; cannot unwrap as a single block")
        }
        return rootBlock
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
    private fun cidPrefixLength(section: ByteArray): Int {
        var pos = 0
        val (version, p1) = readCidVarint(section, pos); pos = p1
        if (version != 1L) throw CarException("CAR block CID is not CIDv1")
        val (_, p2) = readCidVarint(section, pos); pos = p2
        val (hashType, p3) = readCidVarint(section, pos); pos = p3
        if (hashType != HASH_SHA2_256) throw CarException("CAR block CID hash is not sha2-256")
        val (digestLen, p4) = readCidVarint(section, pos); pos = p4
        if (digestLen != 32L || pos + digestLen > section.size) {
            throw CarException("malformed CID digest in CAR block")
        }
        return (pos + digestLen).toInt()
    }

    /** Codec varint of a CIDv1 byte string. */
    private fun cidCodec(cid: ByteArray): Long {
        val (_, p1) = readCidVarint(cid, 0)
        val (codec, _) = readCidVarint(cid, p1)
        return codec
    }
}
