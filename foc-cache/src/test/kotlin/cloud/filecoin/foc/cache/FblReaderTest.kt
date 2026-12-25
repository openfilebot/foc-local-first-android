package cloud.filecoin.foc.cache

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.InterruptedIOException
import java.security.MessageDigest

/**
 * Fixture parity for the Kotlin FBL reader against the shared vectors in
 * `fbl-vectors.json` (copied verbatim from haven-aol
 * `tests/fixtures/fbl-vectors.json`; the Python and TypeScript suites
 * iterate the same vectors and must agree).
 */
class FblReaderTest {

    private val fixture: JsonObject by lazy {
        val text = javaClass.getResourceAsStream("/fbl-vectors.json")!!
            .readBytes().toString(Charsets.UTF_8)
        Json.parseToJsonElement(text).jsonObject
    }

    private fun hex(s: String): ByteArray {
        val out = ByteArray(s.length / 2)
        for (i in out.indices) {
            out[i] = s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    private fun ByteArray.toHex(): String =
        joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    private fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    private fun syntheticLeafCid(index: Int): ByteArray =
        byteArrayOf(1, 0x55, 0x12, 32) + sha256("fbl-leaf-$index".toByteArray())

    private fun syntheticLeafBytes(index: Int, length: Int): ByteArray {
        val shift = (index * 31) % 256
        val out = ByteArray(length)
        for (i in 0 until length) out[i] = ((i + shift) % 256).toByte()
        return out
    }

    private fun expandLengths(spec: JsonObject): List<Int> {
        spec["leafLengths"]?.let { arr ->
            return arr.jsonArray.map { it.jsonPrimitive.int }
        }
        val count = spec.getValue("leafCount").jsonPrimitive.int
        val len = spec.getValue("leafLength").jsonPrimitive.int
        val lengths = MutableList(count) { len }
        spec["lastLeafLength"]?.let { lengths[count - 1] = it.jsonPrimitive.int }
        return lengths
    }

    private fun readerFor(vector: JsonObject): Pair<FblReader, ByteArray?> {
        val store = HashMap<String, ByteArray>()
        val fetcher: (ByteArray) -> ByteArray = { cid ->
            store[cid.toHex()] ?: throw IllegalStateException("missing block ${cid.toHex()}")
        }
        return when (vector.getValue("kind").jsonPrimitive.content) {
            "encode" -> {
                val lengths = expandLengths(vector.getValue("input").jsonObject)
                for (b in vector.getValue("expected").jsonObject.getValue("blocks").jsonArray) {
                    val o = b.jsonObject
                    store[o.getValue("cidHex").jsonPrimitive.content] =
                        hex(o.getValue("blockHex").jsonPrimitive.content)
                }
                var expected = ByteArray(0)
                for ((i, n) in lengths.withIndex()) {
                    val bytes = syntheticLeafBytes(i, n)
                    store[syntheticLeafCid(i).toHex()] = bytes
                    expected += bytes
                }
                val root = hex(
                    vector.getValue("expected").jsonObject
                        .getValue("rootCidHex").jsonPrimitive.content,
                )
                FblReader(root, fetcher) to expected
            }
            else -> {
                val input = vector.getValue("input").jsonObject
                for (b in input.getValue("blocks").jsonArray) {
                    val o = b.jsonObject
                    store[o.getValue("cidHex").jsonPrimitive.content] =
                        hex(o.getValue("blockHex").jsonPrimitive.content)
                }
                for (f in input.getValue("fetch").jsonArray) {
                    val o = f.jsonObject
                    store[o.getValue("cidHex").jsonPrimitive.content] =
                        hex(o.getValue("dataHex").jsonPrimitive.content)
                }
                val root = hex(input.getValue("rootCidHex").jsonPrimitive.content)
                FblReader(root, fetcher) to null
            }
        }
    }

    @Test
    fun constantsMatchFixture() {
        val c = fixture.getValue("constants").jsonObject
        assertEquals(c.getValue("leafSizeBytes").jsonPrimitive.long, Fbl.LEAF_SIZE_BYTES)
        assertEquals(c.getValue("fanout").jsonPrimitive.int, Fbl.FANOUT)
        assertEquals(c.getValue("maxDepth").jsonPrimitive.int, Fbl.MAX_DEPTH)
        assertEquals(c.getValue("maxLeaves").jsonPrimitive.int, Fbl.MAX_LEAVES)
        assertEquals(c.getValue("layoutId").jsonPrimitive.content, Fbl.LAYOUT_ID)
    }

    @Test
    fun fixtureReaderVectors() {
        for (v in fixture.getValue("vectors").jsonArray) {
            val vector = v.jsonObject
            val name = vector.getValue("name").jsonPrimitive.content
            val (reader, expectedBytes) = readerFor(vector)
            if (vector.getValue("kind").jsonPrimitive.content == "negative") {
                val code = vector.getValue("expected").jsonObject
                    .getValue("errorCode").jsonPrimitive.content
                val type = when (code) {
                    "length-mismatch" -> FblLengthMismatchException::class.java
                    "depth-exceeded" -> FblDepthExceededException::class.java
                    "too-many-leaves" -> FblTooManyLeavesException::class.java
                    else -> FblInvalidNodeException::class.java
                }
                assertThrows("vector $name", type) {
                    reader.readAt(0, maxOf(1L, reader.size()).toInt())
                }
            } else {
                val expected = expectedBytes!!
                assertEquals("vector $name size", expected.size.toLong(), reader.size())
                assertArrayEquals("vector $name full read", expected, reader.readAt(0, expected.size))
                if (expected.size > 3) {
                    assertArrayEquals(
                        "vector $name slice",
                        expected.copyOfRange(1, expected.size - 1),
                        reader.readAt(1, expected.size - 2),
                    )
                }
            }
        }
    }

    @Test
    fun bareBytesRootIsSingleLeafPassthrough() {
        val data = "hello fbl".toByteArray()
        val cid = byteArrayOf(1, 0x55, 0x12, 32) + sha256(data)
        var fetches = 0
        val reader = FblReader(cid) { fetches++; data }
        assertEquals(data.size.toLong(), reader.size())
        assertArrayEquals("llo".toByteArray(), reader.readAt(2, 3))
        assertTrue(fetches >= 1)
    }

    @Test
    fun inlineBytesAndSingleLinkFormsAreAccepted() {
        // Node [[3, h'abc']] — inline bytes entry, no leaf fetch needed.
        val inlineBlock = hex("81820343616263")
        val inlineRoot = byteArrayOf(1, 0x71, 0x12, 32) + sha256(inlineBlock)
        val inlineReader = FblReader(inlineRoot) { cid ->
            if (cid.contentEquals(inlineRoot)) inlineBlock
            else throw IllegalStateException("unexpected leaf fetch")
        }
        assertArrayEquals("abc".toByteArray(), inlineReader.readAt(0, 3))

        // Root block that is a bare tag-42 link to a raw leaf.
        val leaf = "xyz".toByteArray()
        val leafCid = byteArrayOf(1, 0x55, 0x12, 32) + sha256(leaf)
        val linkBlock = hex("d82a5825") + byteArrayOf(0) + leafCid
        val linkRoot = byteArrayOf(1, 0x71, 0x12, 32) + sha256(linkBlock)
        val store = mapOf(linkRoot.toHex() to linkBlock, leafCid.toHex() to leaf)
        val linkReader = FblReader(linkRoot) { cid -> store[cid.toHex()]!! }
        assertEquals(3L, linkReader.size())
        assertArrayEquals(leaf, linkReader.readAt(0, 3))
    }

    @Test
    fun intermediateNodesAreCachedAcrossReads() {
        val vector = fixture.getValue("vectors").jsonArray
            .map { it.jsonObject }
            .first { it.getValue("name").jsonPrimitive.content == "two-leaves" }
        val store = HashMap<String, ByteArray>()
        for (b in vector.getValue("expected").jsonObject.getValue("blocks").jsonArray) {
            val o = b.jsonObject
            store[o.getValue("cidHex").jsonPrimitive.content] =
                hex(o.getValue("blockHex").jsonPrimitive.content)
        }
        val lengths = expandLengths(vector.getValue("input").jsonObject)
        for ((i, n) in lengths.withIndex()) {
            store[syntheticLeafCid(i).toHex()] = syntheticLeafBytes(i, n)
        }
        val rootHex = vector.getValue("expected").jsonObject
            .getValue("rootCidHex").jsonPrimitive.content
        var nodeFetches = 0
        val reader = FblReader(hex(rootHex)) { cid ->
            if (cid.toHex() == rootHex) nodeFetches++
            store[cid.toHex()]!!
        }
        reader.readAt(0, 4)
        reader.readAt(4, 4)
        reader.readAt(0, 12)
        assertEquals(1, nodeFetches)
    }

    @Test
    fun outOfRangeAndBadArgsRaise() {
        val data = "abc".toByteArray()
        val cid = byteArrayOf(1, 0x55, 0x12, 32) + sha256(data)
        val reader = FblReader(cid) { data }
        assertThrows(FblInvalidNodeException::class.java) { reader.readAt(2, 2) }
        assertThrows(FblInvalidNodeException::class.java) { reader.readAt(-1, 1) }
        assertArrayEquals(ByteArray(0), reader.readAt(3, 0))
    }

    @Test
    fun leafLengthLieIsRejectedOnRead() {
        // Root declares 5 bytes for a leaf that actually holds 3 ("abc"
        // synthetic leaf 0): flattening succeeds, the read must fail.
        val vector = fixture.getValue("vectors").jsonArray
            .map { it.jsonObject }
            .first { it.getValue("name").jsonPrimitive.content == "negative-length-lie" }
        val (reader, _) = readerFor(vector)
        assertThrows(FblLengthMismatchException::class.java) { reader.readAt(0, 5) }
    }

    @Test
    fun interruptedFetchPropagatesInterruptedIOExceptionAndRestoresInterruptFlag() {
        val data = "abc".toByteArray()
        val cid = byteArrayOf(1, 0x55, 0x12, 32) + sha256(data)
        val reader = FblReader(cid) {
            throw InterruptedException("exoplayer seek interrupt")
        }
        try {
            assertThrows(InterruptedIOException::class.java) { reader.readAt(0, 3) }
            assertTrue("interrupt status must remain set", Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }
}
