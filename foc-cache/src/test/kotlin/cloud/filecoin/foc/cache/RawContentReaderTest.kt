package cloud.filecoin.foc.cache

import cloud.filecoin.foc.cache.RetrievalPolicy.*
import kotlinx.coroutines.async
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import java.net.Inet4Address
import java.net.InetAddress
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger

class RawContentReaderTest {
    private val dir = Files.createTempDirectory("foc-raw").toFile()
    private val leaf = FblManifestFixture.case("flat").getValue("leaves").jsonArray.first().jsonObject
    private val payload = FblManifestFixture.hex(leaf.getValue("dataHex").jsonPrimitive.content)
    private val car = FblManifestFixture.hex(leaf.getValue("pieceBytesHex").jsonPrimitive.content)
    private val piece = PieceRef(PieceCidVerifier.computePieceCidV2(car), car.size.toLong(), emptyList())
    private fun ref(bytes: ByteArray) = RawContentRef(
        FblCids.encode(byteArrayOf(1, 0x55, 0x12, 32) + MessageDigest.getInstance("SHA-256").digest(bytes)),
        bytes.size.toLong(), piece,
    )
    private val calls = AtomicInteger()
    private val providerPieces = mutableMapOf<String, ByteArray>()
    private val cache = FocCache.forJvmTest(
        Config(cacheDir = dir, quotaBytes = 1L shl 20, enableProviderLookup = false),
        object : Retriever {
            override suspend fun fetch(ref: PieceRef): ByteArray {
                calls.incrementAndGet()
                return providerPieces[ref.pieceCid] ?: car
            }
        },
    )
    private val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)) as Inet4Address
    private val server = MockWebServer().also { it.start(loopback, 0) }
    private val endpoints = listOf(LanGateway(loopback, server.port, 2000))
    private val raw = ref("synthetic!".toByteArray())
    private fun response(range: String, body: String) = MockResponse().setResponseCode(206)
        .setHeader("Content-Range", "bytes $range").setBody(body)

    @After fun cleanup() {
        cache.close()
        server.shutdown()
        dir.deleteRecursively()
    }

    private val flat = FblManifestFixture.case("flat")
    private val root = flat.getValue("rootCid").jsonPrimitive.content
    private val manifest = FblManifestFixture.hex(flat.getValue("manifestCarHex").jsonPrimitive.content)
    private val manifestRef = ref(manifest).copy(carPiece = PieceRef(
        flat.getValue("manifestPieceCid").jsonPrimitive.content,
        FblManifestFixture.hex(flat.getValue("manifestPieceHex").jsonPrimitive.content).size.toLong(),
        emptyList(),
    ))
    private fun serve(bytes: ByteArray) = server.enqueue(MockResponse().setBody(okio.Buffer().write(bytes)))

    // foc_cache::fee::seal_stream(&plain, &[19;32], &[1,2,3,4,5,6,7], 4096)
    private val feeKey = ByteArray(32) { 19 }
    private val plain = ByteArray(4213) { (it % 239).toByte() }
    private val sealedBytes by lazy {
        val input = requireNotNull(javaClass.getResourceAsStream("/fee-rust-stream.hex"))
        FblManifestFixture.hex(input.bufferedReader().use { it.readLines().joinToString("") })
    }

    private fun providerRef(data: ByteArray): RawContentRef {
        val content = ref(data)
        val cid = FblCids.decode(content.encryptedRootCid)
        val bytes = fixtureCar(cid, cid to data)
        val id = PieceCidVerifier.computePieceCidV2(bytes)
        providerPieces[id] = bytes
        return content.copy(carPiece = PieceRef(id, bytes.size.toLong(), emptyList()))
    }

    @Test fun feeWrappedRecipientAuthenticatesEvenEmptyPlaintext() = runBlocking {
        val kek = ByteArray(32) { 17 }
        val cek = ByteArray(32) { 23 }
        val iv = ByteArray(12) { it.toByte() }
        val wrap = javax.crypto.Cipher.getInstance("AESWrap")
        wrap.init(javax.crypto.Cipher.WRAP_MODE, javax.crypto.spec.SecretKeySpec(kek, "AES"))
        val wrapped = wrap.wrap(javax.crypto.spec.SecretKeySpec(cek, "AES"))
        val protectedBstr = FblManifestFixture.hex("51a20103054c") + iv
        val seal = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        seal.init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(cek, "AES"),
            javax.crypto.spec.GCMParameterSpec(128, iv))
        seal.updateAAD(FblManifestFixture.hex("8367456e6372797074") + protectedBstr + byteArrayOf(0x40))
        val body = seal.doFinal(ByteArray(0))
        val envelope = FblManifestFixture.hex("d86084") + protectedBstr +
            FblManifestFixture.hex("a0f6818340a101245828") + wrapped
        val content = providerRef(envelope + body)
        cache.get(requireNotNull(content.carPiece))
        assertTrue(runCatching { cache.openFeePlayback(content, ByteArray(32), DeviceOnly) }.isFailure)
        cache.openFeePlayback(content, kek, DeviceOnly).use {
            assertEquals(0L, it.length)
            assertArrayEquals(ByteArray(0), it.readAt(0, 0))
        }
        body[0] = (body[0].toInt() xor 1).toByte()
        val bad = providerRef(envelope + body)
        cache.get(requireNotNull(bad.carPiece))
        val failure = runCatching { cache.openFeePlayback(bad, kek, DeviceOnly) }.exceptionOrNull()
        assertTrue(failure is javax.crypto.AEADBadTagException)
    }

    @Test fun feeRejectsMalformedHeadersWithoutFallback() = runBlocking {
        val malformed = listOf(
            "d08345a201030103a0f6", // duplicate algorithm
            "d08343a10103a10601f6", // partial IV
            "d08346a20103028109a0f6", // unknown critical field
            "d0835affffffff", // truncated oversized protected header
        )
        for (hex in malformed) {
            val bytes = FblManifestFixture.hex(hex) + ByteArray(32)
            serve(bytes)
            assertTrue(runCatching { cache.openFeePlayback(ref(bytes), feeKey, LocalOnly, endpoints) }.isFailure)
        }
        assertEquals(malformed.size, server.requestCount)
        assertEquals(0, calls.get())
    }

    @Test fun rustFeeLocalOnlyAuthenticatesCompleteChunksBeforeRelease() = runBlocking {
        val content = ref(sealedBytes).copy(carPiece = null)
        server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
            override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse {
                val (a, b) = request.getHeader("Range")!!.removePrefix("bytes=").split("-").map(String::toInt)
                return MockResponse().setResponseCode(206)
                    .setHeader("Content-Range", "bytes $a-$b/${sealedBytes.size}")
                    .setBody(okio.Buffer().write(sealedBytes, a, b - a + 1))
            }
        }
        assertTrue(runCatching { cache.openFeePlayback(content, ByteArray(32), LocalOnly, endpoints) }.isFailure)
        cache.openFeePlayback(content, feeKey, LocalOnly, endpoints).use { playback ->
            assertEquals(4213L, playback.length)
            assertArrayEquals(plain.copyOfRange(4090, 4110), playback.readAt(4090, 20))
            assertArrayEquals(ByteArray(0), playback.readAt(4213, 0))
            assertTrue(runCatching { playback.readAt(Long.MAX_VALUE, 2) }.isFailure)
            sealedBytes[sealedBytes.lastIndex] = (sealedBytes.last().toInt() xor 1).toByte()
            val failure = runCatching { playback.readAt(4095, 2) }.exceptionOrNull()
            assertTrue(failure is javax.crypto.AEADBadTagException)
            val before = server.requestCount
            cache.onNetworkChanged()
            assertTrue(runCatching { playback.readAt(0, 1) }.isFailure)
            assertEquals(before, server.requestCount)
        }
        assertEquals(0, calls.get())
    }

    @Test fun rustFeeDeviceOnlyAndRemoteOnlyAreIsolated() = runBlocking {
        val content = providerRef(sealedBytes)
        assertTrue(runCatching { cache.openFeePlayback(content, feeKey, DeviceOnly, endpoints) }.isFailure)
        assertEquals(0, calls.get())
        val carRef = requireNotNull(content.carPiece)
        cache.get(carRef)
        calls.set(0)
        val offline = cache.openFeePlayback(content, feeKey, DeviceOnly, endpoints)
        offline.use {
            cache.onNetworkChanged()
            assertArrayEquals(plain, it.readAt(0, plain.size))
        }
        assertTrue(runCatching { offline.readAt(0, 1) }.isFailure)
        assertEquals(0, calls.get())
        cache.openFeePlayback(content, feeKey, RemoteOnly, endpoints).use {
            assertArrayEquals(plain.copyOfRange(1, 5), it.readAt(1, 4))
            providerPieces.getValue(carRef.pieceCid).fill(0)
            assertTrue(runCatching { it.readAt(1, 4) }.isFailure)
        }
        assertEquals(4, calls.get())
        assertEquals(0, server.requestCount)
    }

    @Test fun rustFeeAcrossFblLeavesAndTags() = runBlocking {
        val leaves = listOf(sealedBytes.copyOfRange(0, 4100), sealedBytes.copyOfRange(4100, sealedBytes.size))
        val tree = okio.Buffer().writeByte(0x82)
        val index = okio.Buffer().writeByte(0xa1).writeByte(0x75).writeUtf8(FblManifest.INDEX_MARKER).writeByte(0x82)
        for (bytes in leaves) {
            val content = providerRef(bytes)
            val id = requireNotNull(content.carPiece).pieceCid
            index.writeByte(0x78).writeByte(id.length).writeUtf8(id)
            tree.writeByte(0x82)
            if (bytes.size > 255) tree.writeByte(0x19).writeShort(bytes.size)
            else tree.writeByte(0x18).writeByte(bytes.size)
            tree.write(FblManifestFixture.hex("d82a582500")).write(FblCids.decode(content.encryptedRootCid))
        }
        fun node(data: ByteArray) = byteArrayOf(1, 0x71, 0x12, 32) + MessageDigest.getInstance("SHA-256").digest(data)
        val rootBlock = tree.readByteArray()
        val indexBlock = index.readByteArray()
        val rootCid = node(rootBlock)
        val inner = fixtureCar(rootCid, rootCid to rootBlock, node(indexBlock) to indexBlock)
        serve(inner)
        leaves.forEach(::serve)
        cache.openFblFeePlayback(FblCids.encode(rootCid), providerRef(inner), feeKey, LocalOnly, endpoints,
            prefetchInBackground = true).use {
            assertArrayEquals(plain.copyOfRange(3999, 4199), it.readAt(3999, 200))
            assertArrayEquals(plain, it.readAt(0, plain.size))
            cache.onNetworkChanged()
            assertTrue(runCatching { it.readAt(0, 1) }.isFailure)
        }
        assertEquals(3, server.requestCount)
        assertEquals(0, calls.get())
    }

    @Test fun scopedMultipartSeekAndPrefetchStayOnLan() = runBlocking {
        serve(manifest)
        val file = FblManifestFixture.hex(flat.getValue("fileHex").jsonPrimitive.content)
        serve(file.copyOfRange(0, 6))
        serve(file.copyOfRange(6, 10))
        serve(file.copyOfRange(10, 16))
        cache.openFblSession(root, manifestRef, LocalOnly, endpoints, prefetchInBackground = true).use {
            assertArrayEquals(file.copyOfRange(4, 9), it.readAt(4, 5))
            repeat(4) { assertNotNull(server.takeRequest(3, java.util.concurrent.TimeUnit.SECONDS)) }
            assertArrayEquals(file, it.readAt(0, file.size))
            assertFalse(cache.exists(it.manifestPieceCid))
            assertTrue(it.leafPieceCids.none { cid -> cache.exists(cid) })
            cache.onNetworkChanged()
            assertTrue(runCatching { it.readAt(0, 1) }.isFailure)
        }
        assertEquals(4, server.requestCount)
        assertEquals(0, calls.get())
    }

    // The legacy fixture has placeholder piece IDs. Repack the same DAG with
    // real PieceCIDv2 commitments so the provider path verifies every CAR.
    private fun fixtureCar(root: ByteArray, vararg blocks: Pair<ByteArray, ByteArray>): ByteArray {
        val out = okio.Buffer()
        out.write(FblManifestFixture.hex("3aa265726f6f747381d82a582500")).write(root)
        out.write(FblManifestFixture.hex("6776657273696f6e01"))
        for ((cid, bytes) in blocks) {
            var n = cid.size + bytes.size
            while (n >= 128) {
                out.writeByte((n and 127) or 128)
                n = n ushr 7
            }
            out.writeByte(n).write(cid).write(bytes)
        }
        return out.readByteArray()
    }

    @Test fun remoteMultipartBypassesLocalAndSessionCaches() = runBlocking {
        val dag = CarV1.parse(manifest)
        val index = okio.Buffer().writeByte(0xa1).writeByte(0x75).writeUtf8(FblManifest.INDEX_MARKER).writeByte(0x83)
        for (entry in flat.getValue("leaves").jsonArray) {
            val bytes = FblManifestFixture.hex(entry.jsonObject.getValue("pieceBytesHex").jsonPrimitive.content)
            val id = PieceCidVerifier.computePieceCidV2(bytes)
            providerPieces[id] = bytes
            index.writeByte(0x78).writeByte(id.length).writeUtf8(id)
        }
        val data = index.readByteArray()
        val indexCid = byteArrayOf(1, 0x71, 0x12, 32) + MessageDigest.getInstance("SHA-256").digest(data)
        val inner = fixtureCar(dag.root, dag.root to requireNotNull(dag.block(dag.root)), indexCid to data)
        val rawCid = FblCids.decode(ref(inner).encryptedRootCid)
        val outer = fixtureCar(rawCid, rawCid to inner)
        val outerPiece = PieceRef(PieceCidVerifier.computePieceCidV2(outer), outer.size.toLong(), emptyList())
        providerPieces[outerPiece.pieceCid] = outer
        cache.get(outerPiece)
        cache.get(piece)
        calls.set(0)
        cache.openFblSession(root, ref(inner).copy(carPiece = outerPiece), RemoteOnly, endpoints,
            prefetchInBackground = true).use { session ->
            repeat(2) { assertArrayEquals(payload, session.readAt(0, payload.size)) }
        }
        assertEquals(3, calls.get())
        assertEquals(0, server.requestCount)
    }

    @Test fun scopedMultipartRejectsCorruptionAndNetworkChange() = runBlocking {
        serve(manifest)
        serve(ByteArray(payload.size))
        server.enqueue(MockResponse().setResponseCode(404))
        cache.openFblSession(root, manifestRef, LocalOnly, endpoints).use {
            assertTrue(runCatching { it.readAt(0, 1) }.isFailure)
            assertTrue(runCatching { it.readAt(0, 1) }.isFailure)
            cache.onNetworkChanged()
            assertTrue(runCatching { it.readAt(0, 1) }.isFailure)
        }
        assertEquals(3, server.requestCount)
        assertEquals(0, calls.get())
    }

    @Test fun deviceOnlyAndLocalOnlyCannotCallProvider() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(404))
        for (policy in listOf(DeviceOnly, LocalOnly)) {
            cache.openRawContent(raw, policy, endpoints).use { reader ->
                assertTrue(runCatching { reader.readAt(0, 2) }.isFailure)
            }
        }
        assertEquals(1, server.requestCount)
        assertEquals(0, calls.get())
    }

    @Test fun rawSeekAndNetworkChange() = runBlocking {
        server.enqueue(response("2-5/10", "nthe"))
        cache.openRawContent(raw, LocalOnly, endpoints).use { reader ->
            assertArrayEquals("nthe".toByteArray(), reader.readAt(2, 4))
            val request = server.takeRequest()
            assertEquals("/ipfs/${raw.encryptedRootCid}?format=raw", request.path)
            assertEquals("bytes=2-5", request.getHeader("Range"))
            assertNull(request.getHeader("Authorization"))
            cache.onNetworkChanged()
            assertTrue(runCatching { reader.readAt(1, 2) }.isFailure)
            assertTrue(runCatching { reader.readAt(Long.MAX_VALUE, 5) }.isFailure)
        }
        assertEquals(1, server.requestCount)
        assertEquals(0, calls.get())
        assertFalse(cache.exists(piece.pieceCid))
    }

    @Test fun onlyPrivateOnLinkPeersQualify() {
        fun ip(s: String) = java.net.InetAddress.getByName(s) as java.net.Inet4Address
        val source = ip("192.168.2.10")
        assertTrue(VaultHttp.onLink(source, 23, ip("192.168.3.20")))
        assertFalse(VaultHttp.onLink(source, 24, ip("192.168.3.20")))
        assertFalse(VaultHttp.onLink(source, 0, ip("192.168.2.20")))
        assertFalse(VaultHttp.onLink(source, 1, ip("203.0.113.1")))
        assertFalse(VaultHttp.onLink(source, 24, loopback))
    }

    @Test fun rejectsAmbiguousAndOversizedResponses() {
        fun parse(headers: String, body: String) = VaultHttp.response(
            okio.Buffer().writeUtf8("HTTP/1.0 206 Partial Content\r\nContent-Range: bytes 0-1/10\r\n$headers\r\n$body"),
            0, 2, 10)
        assertArrayEquals("sy".toByteArray(), parse("", "sy"))
        for (header in listOf("Transfer-Encoding: chunked", "Content-Length: 2\r\nContent-Length: 2",
            "Content-Encoding: gzip", "Content-Type: text/html", "X: " + "a".repeat(32768),
            "Content-Range: bytes 0-1/10", "Content-Length : 2")) {
            assertTrue(runCatching { parse("$header\r\n", "sy") }.exceptionOrNull() is java.io.IOException)
        }
        assertTrue(runCatching { parse("", "syn") }.isFailure)
        assertTrue(runCatching { parse("", "s") }.isFailure)
    }

    @Test fun invalidResponsesNeverInstall() = runBlocking {
        server.enqueue(response("1-2/10", "sy"))
        server.enqueue(response("0-1/11", "sy"))
        server.enqueue(response("0-1/10", "s"))
        server.enqueue(response("0-1/10", "syn"))
        server.enqueue(MockResponse().setResponseCode(302).setHeader("Location", "/redirect"))
        server.enqueue(MockResponse().setBody("synthetic?"))
        server.enqueue(MockResponse().setBody("synthetic!"))
        cache.openRawContent(raw, LocalOnly, endpoints).use { reader ->
            repeat(5) { assertTrue(runCatching { reader.readAt(0, 2) }.isFailure) }
            assertTrue(runCatching { reader.readAt(0, 10) }.isFailure)
            assertArrayEquals("synthetic!".toByteArray(), reader.readAt(0, 10))
        }
        assertEquals(7, server.requestCount)
        assertFalse(cache.exists(piece.pieceCid))
    }

    @Test fun localCarAndRemoteBypass() = runBlocking {
        cache.get(piece)
        val content = ref(payload)
        cache.openRawContent(content, LocalFirst, endpoints).use {
            assertArrayEquals(payload, it.readAt(0, payload.size))
        }
        assertEquals(1, calls.get())
        cache.openRawContent(content, RemoteOnly, endpoints).use { reader ->
            val first = async { reader.readAt(0, payload.size) }
            val second = async { reader.readAt(1, payload.size - 1) }
            assertArrayEquals(payload, first.await())
            assertArrayEquals(payload.copyOfRange(1, payload.size), second.await())
        }
        assertEquals(2, calls.get())
        assertEquals(0, server.requestCount)
    }

    @Test fun localFirstEscalatesOnce() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(404))
        cache.openRawContent(ref(payload), LocalFirst, endpoints).use { reader ->
            repeat(2) { assertArrayEquals(payload, reader.readAt(0, payload.size)) }
        }
        assertEquals(1, calls.get())
        assertEquals(1, server.requestCount)
    }

    @Test fun transformedDeviceFileRejected() = runBlocking {
        cache.get(piece, PieceTransform { _, _, output -> output.write(payload) })
        cache.openRawContent(ref(payload), DeviceOnly).use { reader ->
            assertTrue(runCatching { reader.readAt(0, 1) }.isFailure)
        }
        assertEquals(1, calls.get())
    }

    @Test fun noUnboundSocketInProductionMode() = runBlocking {
        FocCache.forJvmTest(cache.config, allowLoopback = false).use { unbound ->
            unbound.openRawContent(raw, LocalOnly, endpoints).use { reader ->
                val error = runCatching { reader.readAt(0, 2) }.exceptionOrNull()
                assertEquals("no authorized Vault network", error?.message)
            }
        }
        assertEquals(0, server.requestCount)
    }

    @Test fun coroutineCancellationClosesPendingSocket() = runBlocking {
        server.enqueue(MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE))
        cache.openRawContent(raw, LocalOnly, listOf(LanGateway(loopback, server.port, 30000))).use { reader ->
            val read = async(Dispatchers.IO) { reader.readAt(2, 4) }
            assertNotNull(server.takeRequest(3, java.util.concurrent.TimeUnit.SECONDS))
            read.cancel()
            kotlinx.coroutines.withTimeout(3000) { read.join() }
            assertTrue(read.isCancelled)
        }
        assertEquals(0, calls.get())
    }

    @Test fun networkChangeCancelsPendingLanRead() = runBlocking {
        server.enqueue(MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE))
        val longTimeout = LanGateway(loopback, server.port, 30000)
        cache.openRawContent(raw, LocalOnly, listOf(longTimeout)).use { reader ->
            val read = async(Dispatchers.IO) { runCatching { reader.readAt(2, 4) } }
            assertNotNull(server.takeRequest(3, java.util.concurrent.TimeUnit.SECONDS))
            cache.onNetworkChanged()
            val result = kotlinx.coroutines.withTimeout(3000) { read.await() }
            assertTrue(result.exceptionOrNull() is java.io.IOException)
        }
        assertEquals(0, calls.get())
    }

    @Test fun locatorIsBoundToExactQuestionAndCanonicalSingleFrame() {
        val content = providerRef(sealedBytes)
        val expected = requireNotNull(content.carPiece)
        val q = VaultDiscovery.locatorQuery(1425, expected.pieceCid)
        val value = "raw1=${content.encryptedRootCid}:${content.logicalSize}".toByteArray()
        val answer = q.copyOf().apply { this[2] = 0x84.toByte(); this[7] = 1 } +
            q.copyOfRange(12, q.size) + byteArrayOf(0,0,0,0,0,(value.size+1).toByte(),value.size.toByte()) + value
        assertEquals(content, VaultDiscovery.locatorReply(answer, q, expected))
        for (n in answer.indices) assertNull(VaultDiscovery.locatorReply(answer.copyOf(n), q, expected))
        assertNull(VaultDiscovery.locatorReply(answer + 0.toByte(), q, expected))
        assertNull(VaultDiscovery.locatorReply(answer, VaultDiscovery.locatorQuery(1426, expected.pieceCid), expected))
        assertNull(VaultDiscovery.locatorReply(answer, VaultDiscovery.locatorQuery(1425, piece.pieceCid), piece))
        val cid = FblCids.decode(content.encryptedRootCid)
        assertArrayEquals(providerPieces[expected.pieceCid], vaultPrefix(cid, content.logicalSize) + sealedBytes)
    }

    @Test fun freshPieceOnlyClientRecoversFromOfflineVault() = runBlocking {
        // Opt in only with a dedicated disposable loopback Vault controlled by this test run.
        val folder = System.getenv("FOC_TEST_EMPTY_VAULT")
        org.junit.Assume.assumeNotNull(folder)
        val vault = java.io.File(requireNotNull(folder))
        require(vault.resolve("synthetic-test-only").isFile)
        val content = providerRef(sealedBytes)
        val expected = requireNotNull(content.carPiece).copy(size = 0)
        val file = vault.resolve(expected.pieceCid)
        check(file.createNewFile())
        file.writeBytes(providerPieces.getValue(expected.pieceCid))
        fun command(vararg args: String) {
            val proc = ProcessBuilder("haven-vault", *args).redirectErrorStream(true).start()
            val report = proc.inputStream.bufferedReader().use { it.readText() }
            assertEquals(report, 0, proc.waitFor())
        }
        command("select", vault.path, "synthetic", content.encryptedRootCid, expected.pieceCid)
        command("live-cache", vault.path, "synthetic")
        check(file.delete())
        providerPieces.clear()
        cache.enableLoopbackDiscovery(loopback, 500)
        assertNull(cache.recoverVaultPiece(expected, DeviceOnly))
        assertNull(cache.recoverVaultPiece(expected, RemoteOnly))
        assertFalse(cache.exists(expected.pieceCid))
        val installed = requireNotNull(cache.recoverVaultPiece(expected, LocalOnly))
        assertEquals(expected.pieceCid, PieceCidVerifier.computePieceCidV2(installed.readBytes()))
        assertTrue(cache.exists(expected.pieceCid))
        cache.onNetworkChanged()
        cache.openFeePlayback(content.copy(carPiece = expected), feeKey, DeviceOnly).use {
            assertArrayEquals(plain.copyOfRange(4090, 4110), it.readAt(4090, 20))
        }
        assertEquals(0, calls.get())
    }

    @Test fun offlineKuboRawRanges() = runBlocking {
        // Opt in only with a disposable loopback gateway seeded with "synthetic!".
        val port = System.getenv("FOC_TEST_KUBO_PORT")?.toInt()
        org.junit.Assume.assumeNotNull(port)
        val gateway = LanGateway(loopback, checkNotNull(port), 3000)
        cache.openRawContent(raw.copy(carPiece = null), LocalOnly, listOf(gateway)).use { reader ->
            assertArrayEquals("etic!".toByteArray(), reader.readAt(5, 5))
            assertArrayEquals("synt".toByteArray(), reader.readAt(0, 4))
            assertArrayEquals("synthetic!".toByteArray(), reader.readAt(0, 10))
        }
        assertEquals(0, calls.get())
    }

    @Test fun discoversOfflineVaultWithoutGatewayPort() = runBlocking {
        org.junit.Assume.assumeTrue(System.getenv("FOC_TEST_VAULT_DISCOVERY") == "1")
        cache.enableLoopbackDiscovery(loopback, 500)
        cache.openRawContent(raw.copy(carPiece = null), LocalOnly).use { reader ->
            assertArrayEquals("etic!".toByteArray(), reader.readAt(5, 5))
            assertArrayEquals("synt".toByteArray(), reader.readAt(0, 4))
            assertArrayEquals("synthetic!".toByteArray(), reader.readAt(0, 10))
            cache.onNetworkChanged()
            assertTrue(runCatching { reader.readAt(0, 2) }.exceptionOrNull() is java.io.IOException)
        }
        assertEquals(0, calls.get())
    }

    @Test fun networkChangeDoesNotEscalateStaleLocalFirst() = runBlocking {
        server.enqueue(MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE))
        cache.openRawContent(ref(payload), LocalFirst, endpoints).use { reader ->
            val pending = async(Dispatchers.IO) { runCatching { reader.readAt(0, 1) } }
            assertNotNull(server.takeRequest(3, java.util.concurrent.TimeUnit.SECONDS))
            cache.onNetworkChanged()
            assertTrue(kotlinx.coroutines.withTimeout(3000) { pending.await() }.exceptionOrNull() is java.io.IOException)
            assertTrue(runCatching { reader.readAt(0, 1) }.isFailure)
        }
        assertEquals(0, calls.get())
    }

    @Test fun discoveryRejectsWrongIdTruncationAndUnrelatedAddresses() {
        val query = VaultDiscovery.query(2345)
        val reply = query.copyOf().apply { this[2] = 0x84.toByte(); this[7] = 1; this[11] = 3 }
        val service = query.copyOfRange(12, query.size - 4)
        val label = byteArrayOf(1, 97)
        val instance = label + service
        val host = label + byteArrayOf(5) + "local".toByteArray() + byteArrayOf(0)
        fun record(name: ByteArray, type: Int, data: ByteArray) =
            name + byteArrayOf(0, type.toByte(), 0, 1, 0, 0, 0, 8, 0, data.size.toByte()) + data
        val txt = byteArrayOf(3) + "v=1".toByteArray() + byteArrayOf(11) + "path=/ipfs/".toByteArray() +
            byteArrayOf(11) + "range=bytes".toByteArray()
        val packet = reply + record(service, 12, instance) +
            record(instance, 33, byteArrayOf(0, 0, 0, 0, 31, 16) + host) +
            record(instance, 16, txt) + record(host, 1, loopback.address)
        assertEquals(7952 to 8, VaultDiscovery.parse(packet, query, loopback))
        assertNull(VaultDiscovery.parse(packet, VaultDiscovery.query(2346), loopback))
        for (n in packet.indices) assertNull(VaultDiscovery.parse(packet.copyOf(n), query, loopback))
        packet[packet.lastIndex] = 2
        assertNull(VaultDiscovery.parse(packet, query, loopback))
    }
}
