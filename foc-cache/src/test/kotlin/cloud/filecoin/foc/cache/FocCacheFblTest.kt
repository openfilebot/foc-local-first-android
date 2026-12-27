package cloud.filecoin.foc.cache

import cloud.filecoin.foc.cache.FblManifestFixture.case
import cloud.filecoin.foc.cache.FblManifestFixture.hex
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.time.Duration
import java.util.Collections

/**
 * End-to-end [FocCache.openFbl] over the Python-built manifest fixture:
 * manifest piece and leaf pieces are served by a fake [Retriever] as the
 * single-block CAR bytes a storage provider would return, and the reader
 * must reassemble the exact file bytes haven-cli sliced.
 */
class FocCacheFblTest {

    private class FakeRetriever(private val pieces: MutableMap<String, ByteArray>) : Retriever {
        var calls = 0
        val seenRefs: MutableList<PieceRef> = Collections.synchronizedList(ArrayList())
        @Volatile var offline = false

        override suspend fun probe(ref: PieceRef): Boolean {
            if (offline) throw PieceUnavailableException("offline ${ref.pieceCid}")
            return pieces.containsKey(ref.pieceCid)
        }

        override suspend fun fetch(ref: PieceRef): ByteArray {
            calls++
            seenRefs += ref
            if (offline) throw PieceUnavailableException("offline ${ref.pieceCid}")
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

    private fun cache(retriever: Retriever, quotaBytes: Long = 1L shl 20): FocCache = FocCache.forJvmTest(
        Config(
            cacheDir = tmpDir,
            quotaBytes = quotaBytes,
            blockTtl = Duration.ZERO,
            chunkSize = 4,
            enableProviderLookup = false,
            verifyPieceCid = false,
        ),
        retriever,
    ).also { caches += it }

    private fun piecesFor(c: JsonObject): MutableMap<String, ByteArray> {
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
        val cache = cache(FakeRetriever(mutableMapOf(pieceCid to pieceBytes)))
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

    @Test
    fun residencyAndAvailabilityTrackManifestVsAllLeaves(): Unit = runBlocking {
        val c = case("flat")
        val pieces = piecesFor(c)
        val retriever = FakeRetriever(pieces)
        val foc = cache(retriever)
        val ref = manifestRef(c)
        val leaves = c.getValue("leaves").jsonArray.map { it.jsonObject }

        assertNull(foc.fblResidency(ref.pieceCid))
        assertFalse(foc.hasCompleteContent(ref.pieceCid))

        // Loading only the manifest must NOT mark the multi-part file complete.
        foc.get(ref)
        assertTrue(foc.exists(ref.pieceCid))
        assertEquals(FblResidency.MANIFEST_ONLY, foc.fblResidency(ref.pieceCid))
        assertFalse(foc.hasCompleteContent(ref.pieceCid))
        assertEquals(16L, foc.declaredFblSize(ref.pieceCid))

        // Drop leaf 1 from remote providers: isAvailable must probe missing leaves, not trust manifest alone.
        val leaf1Cid = leaves[1].getValue("piece").jsonPrimitive.content
        val savedLeaf1 = pieces.remove(leaf1Cid)!!
        assertFalse(foc.isAvailable(ref))
        pieces[leaf1Cid] = savedLeaf1
        assertTrue(foc.isAvailable(ref))

        // Fetch leaf 0 only -> PARTIAL.
        val session = foc.openFblSessionOrNull(ref, prefetchInBackground = false)!!
        try {
            assertArrayEquals("he".toByteArray(), session.readAt(0, 2))
            assertEquals(FblResidency.PARTIAL, foc.fblResidency(ref.pieceCid))
            assertFalse(foc.hasCompleteContent(ref.pieceCid))
            assertFalse(session.isComplete)

            // Read remaining leaves -> COMPLETE.
            val expected = hex(c.getValue("fileHex").jsonPrimitive.content)
            assertArrayEquals(expected, session.readAt(0, expected.size))
            assertEquals(FblResidency.COMPLETE, foc.fblResidency(ref.pieceCid))
            assertTrue(foc.hasCompleteContent(ref.pieceCid))
            assertTrue(session.isComplete)
        } finally {
            session.close()
        }

        // Second open while completely offline succeeds from local disk with zero network calls.
        retriever.offline = true
        val callsBeforeOfflinePlay = retriever.calls
        assertTrue(foc.isAvailable(ref))
        val secondSession = foc.openFblSessionOrNull(ref, prefetchInBackground = false)!!
        try {
            assertTrue(secondSession.isComplete)
            val expected = hex(c.getValue("fileHex").jsonPrimitive.content)
            assertArrayEquals(expected, secondSession.readAt(0, expected.size))
        } finally {
            secondSession.close()
        }
        assertEquals(callsBeforeOfflinePlay, retriever.calls)
    }

    @Test
    fun backgroundPrefetchFillsSkippedLeavesAndFiresVerifiedComplete(): Unit = runBlocking {
        val c = case("flat")
        val retriever = FakeRetriever(piecesFor(c))
        val foc = cache(retriever)
        val ref = manifestRef(c)
        val expected = hex(c.getValue("fileHex").jsonPrimitive.content)

        val completed = CompletableDeferred<Unit>()
        val session = foc.openFblSessionOrNull(ref, prefetchInBackground = true)!!
        try {
            val sub = session.onVerifiedComplete { completed.complete(Unit) }
            // Seek directly to the final byte (leaf 2), skipping leaf 0 and leaf 1.
            assertArrayEquals(
                expected.copyOfRange(expected.size - 1, expected.size),
                session.readAt(expected.size - 1L, 1),
            )
            withTimeout(5_000L) { completed.await() }
            sub.close()
            assertTrue(session.isComplete)
            assertTrue(foc.hasCompleteContent(ref.pieceCid))
        } finally {
            session.close()
        }

        // All skipped leaves are now locally playable offline.
        retriever.offline = true
        val offlineReader = foc.openFbl(c.getValue("rootCid").jsonPrimitive.content, ref)
        assertArrayEquals(expected, offlineReader.readAt(0, expected.size))
    }

    @Test
    fun activeSessionPinningEvictsUnrelatedPiecesInsteadOfOwnManifestOrLeaves(): Unit = runBlocking {
        val c = case("flat")
        val pieces = piecesFor(c)
        val decoyCid = "bafkzcibreidecoypiece000000000000000000000000000000000000000000"
        val decoyBytes = ByteArray(600) { 0x5A }
        pieces[decoyCid] = decoyBytes

        val fblTotalPieceBytes = pieces.filterKeys { it != decoyCid }.values.sumOf { it.size }.toLong()
        // Quota fits the entire FBL (manifest + all 3 leaves) comfortably, but NOT decoy + FBL together.
        val tightQuota = fblTotalPieceBytes + 128L
        val retriever = FakeRetriever(pieces)
        val foc = cache(retriever, quotaBytes = tightQuota)
        val ref = manifestRef(c)

        // Cache manifest early, then cache decoy more recently so manifest would be oldest without pinning.
        foc.get(ref)
        foc.get(PieceRef(decoyCid, decoyBytes.size.toLong(), emptyList()))
        assertTrue(foc.exists(decoyCid))

        val session = foc.openFblSessionOrNull(ref, prefetchInBackground = false)!!
        try {
            val expected = hex(c.getValue("fileHex").jsonPrimitive.content)
            assertArrayEquals(expected, session.readAt(0, expected.size))
            assertTrue(session.isComplete)
            assertTrue("manifest + all leaves must survive LRU eviction", foc.hasCompleteContent(ref.pieceCid))
            assertFalse("unrelated decoy piece must be evicted first", foc.exists(decoyCid))
        } finally {
            session.close()
        }
    }

    @Test
    fun tamperedLeafPayloadFailsSha256AndIsRemovedFromLocalStore(): Unit = runBlocking {
        val c = case("flat")
        val pieces = piecesFor(c)
        val leaf1Cid = c.getValue("leaves").jsonArray[1].jsonObject
            .getValue("piece").jsonPrimitive.content
        val corrupted = pieces.getValue(leaf1Cid).copyOf()
        corrupted[corrupted.lastIndex] = (corrupted[corrupted.lastIndex].toInt() xor 0xFF).toByte()
        pieces[leaf1Cid] = corrupted

        val foc = cache(FakeRetriever(pieces))
        val ref = manifestRef(c)
        val expectedLen = hex(c.getValue("fileHex").jsonPrimitive.content).size
        val session = foc.openFblSessionOrNull(ref, prefetchInBackground = false)!!
        try {
            assertThrows(FblInvalidNodeException::class.java) {
                session.readAt(0, expectedLen)
            }
            assertFalse("corrupted leaf must not remain installed", foc.exists(leaf1Cid))
        } finally {
            session.close()
        }
    }

    @Test
    fun leafRequestsInheritManifestProviderUrlsAndStreamFblConcatenatesCleanly(): Unit = runBlocking {
        val c = case("nested")
        val retriever = FakeRetriever(piecesFor(c))
        val foc = cache(retriever)
        val providers = listOf("https://sp1.example", "https://sp2.example")
        val ref = manifestRef(c).copy(providerServiceUrls = providers)

        val out = ByteArrayOutputStream()
        foc.streamFbl(ref).collect { chunk -> out.write(chunk) }
        assertArrayEquals(hex(c.getValue("fileHex").jsonPrimitive.content), out.toByteArray())
        assertTrue(retriever.seenRefs.all { it.providerServiceUrls == providers })
        assertEquals(1 + c.getValue("leaves").jsonArray.size, retriever.calls)

        // Cancellable mid-stream without hanging.
        val firstChunk = foc.streamFbl(ref).take(1).toList()
        assertEquals(1, firstChunk.size)
    }

    @Test
    fun removeManifestRemovesLeafPiecesUnlessSharedWithAnotherCachedManifest(): Unit = runBlocking {
        val flat = case("flat")
        val pieces = piecesFor(flat)
        val sharedLeafCid = flat.getValue("leaves").jsonArray[0].jsonObject
            .getValue("piece").jsonPrimitive.content
        val unsharedLeafCid = flat.getValue("leaves").jsonArray[1].jsonObject
            .getValue("piece").jsonPrimitive.content

        val foc = cache(FakeRetriever(pieces))
        val flatRef = manifestRef(flat)
        foc.fetch(flatRef)
        assertTrue(foc.hasCompleteContent(flatRef.pieceCid))
        assertTrue(foc.exists(sharedLeafCid))
        assertTrue(foc.exists(unsharedLeafCid))

        // Removing the manifest must clean up its leaves so multi-GB downloads don't stay orphaned.
        assertTrue(foc.remove(flatRef.pieceCid))
        assertFalse(foc.exists(flatRef.pieceCid))
        assertFalse(foc.exists(sharedLeafCid))
        assertFalse(foc.exists(unsharedLeafCid))
        assertEquals(0L, foc.space().totalPieces)
    }
}
