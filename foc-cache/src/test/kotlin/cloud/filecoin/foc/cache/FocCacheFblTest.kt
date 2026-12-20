package cloud.filecoin.foc.cache

import cloud.filecoin.foc.cache.FblManifestFixture.case
import cloud.filecoin.foc.cache.FblManifestFixture.hex
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.time.Duration

/**
 * End-to-end [FocCache.openFbl] over the Python-built manifest fixture:
 * manifest piece and leaf pieces are served by a fake [Retriever] as the
 * single-block CAR bytes a storage provider would return, and the reader
 * must reassemble the exact file bytes haven-cli sliced.
 */
class FocCacheFblTest {

    private class FakeRetriever(private val pieces: Map<String, ByteArray>) : Retriever {
        var calls = 0
        override suspend fun fetch(ref: PieceRef): ByteArray {
            calls++
            return pieces[ref.pieceCid] ?: throw PieceUnavailableException("no ${ref.pieceCid}")
        }
    }

    private lateinit var tmpDir: File
    private val caches = mutableListOf<FocCache>()

    @Before fun setUp() { tmpDir = Files.createTempDirectory("foc-fbl").toFile() }

    @After fun tearDown() {
        caches.forEach { it.close() }
        caches.clear()
        tmpDir.deleteRecursively()
    }

    private fun cache(retriever: Retriever): FocCache = FocCache.forJvmTest(
        Config(
            cacheDir = tmpDir,
            quotaBytes = 1L shl 20,
            blockTtl = Duration.ZERO,
            chunkSize = 4,
            enableProviderLookup = false,
            verifyPieceCid = false,
        ),
        retriever,
    ).also { caches += it }

    private fun piecesFor(c: JsonObject): Map<String, ByteArray> {
        val pieces = HashMap<String, ByteArray>()
        pieces[c.getValue("manifestPieceCid").jsonPrimitive.content] =
            hex(c.getValue("manifestPieceHex").jsonPrimitive.content)
        for (leaf in c.getValue("leaves").jsonArray) {
            val o = leaf.jsonObject
            pieces[o.getValue("piece").jsonPrimitive.content] =
                hex(o.getValue("pieceBytesHex").jsonPrimitive.content)
        }
        return pieces
    }

    private fun manifestRef(c: JsonObject): PieceRef = PieceRef(
        pieceCid = c.getValue("manifestPieceCid").jsonPrimitive.content,
        size = hex(c.getValue("manifestPieceHex").jsonPrimitive.content).size.toLong(),
        providerServiceUrls = emptyList(),
    )

    private fun assertCaseReadsBack(name: String) = runBlocking {
        val c = case(name)
        val cache = cache(FakeRetriever(piecesFor(c)))
        val reader = cache.openFbl(
            c.getValue("rootCid").jsonPrimitive.content,
            manifestRef(c),
        )
        val file = hex(c.getValue("fileHex").jsonPrimitive.content)
        assertEquals(file.size.toLong(), reader.size())
        assertArrayEquals(file, reader.readAt(0, file.size))
        if (file.size > 3) {
            assertArrayEquals(
                file.copyOfRange(1, file.size - 1),
                reader.readAt(1, file.size - 2),
            )
        }
    }

    @Test fun flatFileReadsBack() = assertCaseReadsBack("flat")

    @Test fun nestedFileReadsBack() = assertCaseReadsBack("nested")

    @Test
    fun nonManifestPieceIsRejected() {
        val fixture = FblManifestFixture.json
        val pieceCid = fixture.getValue("noIndexManifestPieceCid").jsonPrimitive.content
        val pieceBytes = hex(fixture.getValue("noIndexManifestPieceHex").jsonPrimitive.content)
        val cache = cache(FakeRetriever(mapOf(pieceCid to pieceBytes)))
        val ref = PieceRef(pieceCid, pieceBytes.size.toLong(), emptyList())
        assertThrows(FblInvalidNodeException::class.java) {
            runBlocking {
                cache.openFbl(fixture.getValue("noIndexRootCid").jsonPrimitive.content, ref)
            }
        }
    }

    @Test
    fun missingLeafPieceFailsTheRead(): Unit = runBlocking {
        val c = case("flat")
        val pieces = piecesFor(c).toMutableMap()
        val dropped = c.getValue("leaves").jsonArray[1].jsonObject
            .getValue("piece").jsonPrimitive.content
        pieces.remove(dropped)
        val cache = cache(FakeRetriever(pieces))
        val reader = cache.openFbl(
            c.getValue("rootCid").jsonPrimitive.content,
            manifestRef(c),
        )
        assertThrows(FblInvalidNodeException::class.java) {
            reader.readAt(0, hex(c.getValue("fileHex").jsonPrimitive.content).size)
        }
    }
}
