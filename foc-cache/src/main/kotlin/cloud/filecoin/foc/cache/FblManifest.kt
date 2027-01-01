package cloud.filecoin.foc.cache

/**
 * One leaf of an FBL tree resolved against the manifest's piece index.
 *
 * @property cid raw leaf CID bytes (CIDv1, raw codec, sha2-256).
 * @property pieceCid the Filecoin piece the leaf's block was stored as.
 * @property length declared stored-byte length from the FBL tree. This is
 * a hint only (the FBL spec's "length is not secure"): [FblReader]
 * verifies every fetched leaf against it; never use it for quota,
 * billing, or piece-size accounting.
 */
class FblLeaf(val cid: ByteArray, val pieceCid: String, val length: Long)

/**
 * Resolution of an FBL manifest CAR into the ordered leaf→piece index.
 *
 * This is the Kotlin port of the manifest half of haven-cli's
 * `services/fbl.py`. Layout of a manifest (produced by haven-cli's upload
 * step): the FBL blocks (root + intermediate NestedByteList nodes) packed
 * into one CARv1 whose root is the FBL root CID, plus one extra block
 * `{haven_fbl_piece_index: [pieceCid, ...]}` carrying the ordered leaf
 * piece CIDs. The index block is the discovery record for the whole
 * layout — it lives in the manifest piece on Filecoin, so no other record
 * (Arkiv or otherwise) has to carry FBL fields. A CAR without that block
 * is not an FBL manifest, and callers fall back to their legacy path.
 */
object FblManifest {

    /** Marker key of the manifest block holding the ordered leaf piece CIDs. */
    const val INDEX_MARKER: String = "haven_fbl_piece_index"

    private const val CODEC_RAW = 0x55L
    private const val CODEC_DAG_CBOR = 0x71L
    private const val HASH_SHA2_256 = 0x12L

    /**
     * Ordered leaf piece CIDs from a manifest's index block, or null when
     * the manifest carries no (valid) piece index.
     */
    fun extractPieceIndex(blocks: Map<String, ByteArray>): List<String>? {
        for (block in blocks.values) {
            val value = try {
                DagCbor.decode(block)
            } catch (_: Exception) {
                continue
            }
            if (value is Map<*, *> && value.containsKey(INDEX_MARKER)) {
                val pieces = value[INDEX_MARKER]
                if (pieces is List<*> && pieces.isNotEmpty() &&
                    pieces.all { it is String && it.startsWith("bafkzcib") }
                ) {
                    return pieces.filterIsInstance<String>()
                }
                return null
            }
        }
        return null
    }

    /**
     * Rebuild the ordered `[FblLeaf]` list for [rootCid] from a parsed
     * manifest's [blocks] (see [CarV1.CarFile.blocks]).
     *
     * Returns null when the manifest carries no piece index (a legacy or
     * single-piece CAR) or the tree does not resolve against it, so
     * callers fall back to their normal path instead of guessing.
     */
    fun leafPiecesFromManifest(
        rootCid: ByteArray,
        blocks: Map<String, ByteArray>,
    ): List<FblLeaf>? {
        val pieces = extractPieceIndex(blocks) ?: return null
        val flat = ArrayList<FlatLeaf>()
        try {
            flattenManifest(rootCid, blocks, 0, flat)
        } catch (_: Exception) {
            return null
        }
        val leaves = flat.filter { it.cid != null }
        if (leaves.size != pieces.size || leaves.size > Fbl.MAX_LEAVES) return null
        return leaves.mapIndexed { i, leaf ->
            FblLeaf(requireNotNull(leaf.cid), pieces[i], leaf.length ?: 0L)
        }
    }

    /** Flattened leaf: [cid] null marks an inline-bytes leaf (no piece). */
    private class FlatLeaf(val cid: ByteArray?, var length: Long?)

    private fun flattenManifest(
        cid: ByteArray,
        blocks: Map<String, ByteArray>,
        depth: Int,
        out: ArrayList<FlatLeaf>,
    ) {
        if (depth > Fbl.MAX_DEPTH) {
            throw FblDepthExceededException("FBL tree deeper than MAX_DEPTH=${Fbl.MAX_DEPTH}")
        }
        when (val codec = cidCodec(cid)) {
            CODEC_RAW -> out.add(FlatLeaf(cid.copyOf(), null))
            CODEC_DAG_CBOR -> {
                val block = blocks[cid.toHexKey()]
                    ?: throw FblInvalidNodeException("FBL block missing from manifest")
                val value = DagCbor.decode(block)
                if (value !is List<*>) {
                    throw FblInvalidNodeException("FBL node is not a NestedByteList")
                }
                for (element in value) {
                    if (element !is List<*> || element.size != 2) {
                        throw FblInvalidNodeException("NestedByteList entry must be [length, part]")
                    }
                    val length = element[0] as? Long
                        ?: throw FblInvalidNodeException("NestedByteList length is not an int")
                    if (length < 0) {
                        throw FblLengthMismatchException("negative declared length $length")
                    }
                    val before = out.size
                    when (val part = element[1]) {
                        is DagCbor.Link -> flattenManifest(part.cid, blocks, depth + 1, out)
                        is ByteArray -> {
                            out.add(FlatLeaf(null, length))
                            continue
                        }
                        else -> throw FblInvalidNodeException("unsupported NestedByteList part")
                    }
                    // Declared lengths stay hints; record them per leaf for
                    // the reader's per-leaf verification, splitting a
                    // subtree's total only when it resolves to one leaf.
                    if (out.size == before + 1 && out[before].length == null) {
                        out[before].length = length
                    }
                }
            }
            else -> throw FblInvalidNodeException(
                "unsupported CID codec 0x${codec.toString(16)} in FBL tree",
            )
        }
    }

    /** Codec varint of a CIDv1 sha2-256 byte string, or throw. */
    private fun cidCodec(cid: ByteArray): Long {
        if (cid.isEmpty()) throw FblInvalidNodeException("CID is empty")
        var pos = 0
        val (version, p1) = readVarint(cid, pos); pos = p1
        if (version != 1L) throw FblInvalidNodeException("CID version is not 1")
        val (codec, p2) = readVarint(cid, pos); pos = p2
        val (hashType, p3) = readVarint(cid, pos); pos = p3
        if (hashType != HASH_SHA2_256) {
            throw FblInvalidNodeException("CID hash is not sha2-256")
        }
        val (digestLen, p4) = readVarint(cid, pos); pos = p4
        if (digestLen != 32L || pos + digestLen != cid.size.toLong()) {
            throw FblInvalidNodeException("malformed CID digest")
        }
        return codec
    }

    private fun readVarint(data: ByteArray, start: Int): Pair<Long, Int> {
        var result = 0L
        var shift = 0
        var pos = start
        while (true) {
            if (pos >= data.size || shift > 63) {
                throw FblInvalidNodeException("malformed CID varint")
            }
            val byte = data[pos].toInt() and 0xFF
            pos++
            result = result or ((byte and 0x7F).toLong() shl shift)
            if (byte and 0x80 == 0) return result to pos
            shift += 7
        }
    }
}

/**
 * CIDv1 string ↔ bytes conversion (base32 multibase, `b…` strings).
 *
 * The FBL codec speaks raw CID bytes; app-level records (Arkiv payloads,
 * local databases) speak base32 CID strings. Port of the same helpers in
 * haven-cli's `services/fbl.py`; both must agree byte-for-byte.
 */
object FblCids {

    private const val CODEC_DAG_CBOR = 0x71L
    private const val HASH_SHA2_256 = 0x12L
    private const val BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"

    /** Encode CIDv1 bytes as a base32 multibase (`b…`) CID string. */
    fun encode(cid: ByteArray): String {
        if (cid.isEmpty() || cid[0] != 1.toByte()) {
            throw FblInvalidNodeException("expected CIDv1 bytes")
        }
        return "b" + base32Encode(cid)
    }

    /** Decode a base32 CIDv1 string (`baf…`) to raw CID bytes. */
    fun decode(text: String): ByteArray {
        val trimmed = text.trim()
        if (trimmed.length < 2 || trimmed[0] != 'b') {
            throw FblInvalidNodeException("unsupported CID string (expected CIDv1 base32)")
        }
        val raw = base32Decode(trimmed.substring(1))
        if (raw.isEmpty() || raw[0] != 1.toByte()) {
            throw FblInvalidNodeException("CID version is not 1")
        }
        // Validate structure: version, codec, sha2-256, 32-byte digest.
        var pos = 0
        val (_, p1) = readVarint(raw, pos); pos = p1
        val (_, p2) = readVarint(raw, pos); pos = p2
        val (hashType, p3) = readVarint(raw, pos); pos = p3
        val (digestLen, p4) = readVarint(raw, pos); pos = p4
        if (hashType != HASH_SHA2_256 || digestLen != 32L ||
            pos + digestLen != raw.size.toLong()
        ) {
            throw FblInvalidNodeException("malformed CIDv1 sha2-256 digest")
        }
        return raw
    }

    /**
     * Cheap pre-filter: FBL roots are dag-cbor CIDs. This only decides
     * whether fetching a candidate manifest piece is worth it; the
     * manifest's explicit index block is the actual proof, so a
     * coincidental dag-cbor root is never misread as a file tree.
     */
    fun isFblRootCandidate(cid: String): Boolean = try {
        val raw = decode(cid)
        var pos = 0
        val (_, p1) = readVarint(raw, pos); pos = p1
        val (codec, _) = readVarint(raw, pos)
        codec == CODEC_DAG_CBOR
    } catch (_: Exception) {
        false
    }

    /** Byte-array form of [isFblRootCandidate]. */
    fun isFblRootCandidate(cid: ByteArray): Boolean = try {
        var pos = 0
        val (_, p1) = readVarint(cid, pos); pos = p1
        val (codec, _) = readVarint(cid, pos)
        codec == CODEC_DAG_CBOR
    } catch (_: Exception) {
        false
    }

    internal fun base32Encode(data: ByteArray): String {
        val sb = StringBuilder((data.size * 8 + 4) / 5)
        var buffer = 0
        var bits = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                sb.append(BASE32_ALPHABET[(buffer shr bits) and 0x1F])
            }
        }
        if (bits > 0) {
            sb.append(BASE32_ALPHABET[(buffer shl (5 - bits)) and 0x1F])
        }
        return sb.toString()
    }

    private fun base32Decode(text: String): ByteArray {
        val out = ArrayList<Byte>(text.length * 5 / 8)
        var buffer = 0
        var bits = 0
        for (c in text.lowercase()) {
            val value = BASE32_ALPHABET.indexOf(c)
            if (value < 0) throw FblInvalidNodeException("invalid base32 CID")
            buffer = (buffer shl 5) or value
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out.add(((buffer shr bits) and 0xFF).toByte())
            }
        }
        return ByteArray(out.size) { out[it] }
    }

    private fun readVarint(data: ByteArray, start: Int): Pair<Long, Int> {
        var result = 0L
        var shift = 0
        var pos = start
        while (true) {
            if (pos >= data.size || shift > 63) {
                throw FblInvalidNodeException("malformed CID varint")
            }
            val byte = data[pos].toInt() and 0xFF
            pos++
            result = result or ((byte and 0x7F).toLong() shl shift)
            if (byte and 0x80 == 0) return result to pos
            shift += 7
        }
    }
}
